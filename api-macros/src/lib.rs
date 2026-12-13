//! `#[calls]`: the calls of a protocol, declared as one enum.
//!
//! ```ignore
//! #[calls(Account, error = Reason)]
//! pub enum Request {
//!     /// Makes an account.
//!     #[call(reply = AccountId, audit = Change, who = Admin)]
//!     Add { account: Account },
//!
//!     #[call(reply = Page, audit = Read, who = Admin)]
//!     List { after: Option<AccountId> },
//! }
//! ```
//!
//! Each variant is a call. From the enum this makes, in the same module:
//!
//! * a struct for each call, with the fields of its variant (`Add`, `List`),
//! * the `Request` enum, whose variants hold those structs,
//! * the `Response` enum, whose variants hold what each call answers with
//!   (`Result<reply, error>`),
//! * an `Rpc` impl for each call (its name, how it is audited, who may make it,
//!   and how it is put into and found in a request and a response),
//! * `Handlers`, the trait of whatever can answer every call, and
//!   `Request::dispatch`, which hands a request to the handler for its call.
//!
//! The arguments of `#[calls(..)]`: the group (the variant of the top-level
//! request that holds these calls, and the first half of the name of each
//! call), `error = Type` (what a call answers with when it does not work), and
//! where the group sits: by default in the top-level `crate::Request`, or
//! `module = name` for `crate::name::Request`, or `alone` for a protocol that
//! is only this group.
//!
//! This is for the `api` crate, whose paths it writes (`crate::rpc::Rpc`).

use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
use syn::{
    Attribute, Error, Fields, Ident, ItemEnum, Type, Variant, parse::Parser, parse_macro_input,
};

/// Where the group sits.
enum Place {
    /// A variant of `crate::Request` and `crate::Response`.
    Root,
    /// A variant of `crate::<module>::Request` and `crate::<module>::Response`.
    Module(Ident),
    /// The whole protocol: this group's `Request` and `Response` are the ones
    /// that are sent.
    Alone,
}

struct Group {
    name: Ident,
    error: Type,
    place: Place,
}

/// One call: a variant with what it answers with, how it is audited, who may
/// make it.
struct Call<'a> {
    variant: &'a Variant,
    reply: Type,
    audit: Ident,
    who: Ident,
}

fn group(args: TokenStream) -> syn::Result<Group> {
    let (mut name, mut error, mut module, mut alone) = (None, None, None, false);
    let parser = syn::meta::parser(|meta| {
        if meta.path.is_ident("error") {
            error = Some(meta.value()?.parse::<Type>()?);
        } else if meta.path.is_ident("module") {
            module = Some(meta.value()?.parse::<Ident>()?);
        } else if meta.path.is_ident("alone") {
            alone = true;
        } else if let Some(ident) = meta.path.get_ident() {
            name = Some(ident.clone());
        } else {
            return Err(meta.error("expected the name of the group"));
        }
        Ok(())
    });
    parser.parse(args)?;
    let span = proc_macro2::Span::call_site();
    let place = match (module, alone) {
        (Some(_), true) => return Err(Error::new(span, "`module` and `alone` go together badly")),
        (Some(module), false) => Place::Module(module),
        (None, true) => Place::Alone,
        (None, false) => Place::Root,
    };
    Ok(Group {
        name: name.ok_or_else(|| {
            Error::new(span, "name the group: `#[calls(Account, error = Reason)]`")
        })?,
        error: error.ok_or_else(|| {
            Error::new(
                span,
                "say what a failed call answers with: `error = Reason`",
            )
        })?,
        place,
    })
}

fn call(variant: &Variant) -> syn::Result<Call<'_>> {
    let attr = variant
        .attrs
        .iter()
        .find(|attr| attr.path().is_ident("call"))
        .ok_or_else(|| {
            Error::new_spanned(
                variant,
                "a call says what it answers with and who may make it: `#[call(reply = .., audit = .., who = ..)]`",
            )
        })?;
    let (mut reply, mut audit, mut who) = (None, None, None);
    attr.parse_nested_meta(|meta| {
        if meta.path.is_ident("reply") {
            reply = Some(meta.value()?.parse::<Type>()?);
        } else if meta.path.is_ident("audit") {
            audit = Some(meta.value()?.parse::<Ident>()?);
        } else if meta.path.is_ident("who") {
            who = Some(meta.value()?.parse::<Ident>()?);
        } else {
            return Err(meta.error("expected `reply`, `audit` or `who`"));
        }
        Ok(())
    })?;
    let missing = |what: &str| Error::new_spanned(attr, format!("`#[call]` needs `{what} = ..`"));
    Ok(Call {
        variant,
        reply: reply.ok_or_else(|| missing("reply"))?,
        audit: audit.ok_or_else(|| missing("audit"))?,
        who: who.ok_or_else(|| missing("who"))?,
    })
}

/// The documentation of a variant, to put on its struct.
fn docs(variant: &Variant) -> impl Iterator<Item = &Attribute> {
    variant
        .attrs
        .iter()
        .filter(|attr| attr.path().is_ident("doc"))
}

#[proc_macro_attribute]
pub fn calls(args: TokenStream, item: TokenStream) -> TokenStream {
    let item = parse_macro_input!(item as ItemEnum);
    match expand(args, &item) {
        Ok(tokens) => tokens.into(),
        Err(error) => error.to_compile_error().into(),
    }
}

fn expand(args: TokenStream, item: &ItemEnum) -> syn::Result<TokenStream2> {
    let group = group(args)?;
    let calls = item
        .variants
        .iter()
        .map(call)
        .collect::<syn::Result<Vec<_>>>()?;
    for call in &calls {
        if !matches!(call.variant.fields, Fields::Named(_) | Fields::Unit) {
            return Err(Error::new_spanned(
                call.variant,
                "a call carries named fields: `Add { account: Account }`",
            ));
        }
    }

    let (vis, error) = (&item.vis, &group.error);
    let derives = quote! { #[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)] };
    let names: Vec<&Ident> = calls.iter().map(|c| &c.variant.ident).collect();
    let replies: Vec<&Type> = calls.iter().map(|c| &c.reply).collect();

    // the struct of each call
    let structs = calls.iter().map(|call| {
        let (name, docs) = (&call.variant.ident, docs(call.variant));
        let fields = match &call.variant.fields {
            Fields::Named(named) => named.named.iter().collect(),
            _ => vec![],
        };
        let fields = fields.into_iter().map(|field| {
            let (name, ty, docs) = (
                &field.ident,
                &field.ty,
                field.attrs.iter().filter(|a| a.path().is_ident("doc")),
            );
            quote! { #(#docs)* pub #name: #ty }
        });
        quote! { #derives #(#docs)* #vis struct #name { #(#fields),* } }
    });

    // how a call is put into, and found in, what is sent
    let (top_request, top_response) = match &group.place {
        Place::Root => (quote!(crate::Request), quote!(crate::Response)),
        Place::Module(module) => (
            quote!(crate::#module::Request),
            quote!(crate::#module::Response),
        ),
        Place::Alone => (quote!(Request), quote!(Response)),
    };
    let group_name = &group.name;
    let (wrap_request, wrap_response): (TokenStream2, TokenStream2) = match &group.place {
        Place::Alone => (quote!(inner), quote!(inner)),
        _ => (
            quote!(#top_request::#group_name(inner)),
            quote!(#top_response::#group_name(inner)),
        ),
    };

    let impls = calls.iter().map(|call| {
        let (name, reply) = (&call.variant.ident, &call.reply);
        let (audit, who) = (&call.audit, &call.who);
        let full_name = format!("{group_name}.{name}");
        let unwrap = match &group.place {
            Place::Alone => quote! { response },
            _ => quote! {
                match response {
                    #top_response::#group_name(inner) => inner,
                    _ => return None,
                }
            },
        };
        quote! {
            impl crate::rpc::Rpc for #name {
                const NAME: &'static str = #full_name;
                const AUDIT: crate::rpc::Audit = crate::rpc::Audit::#audit;
                const WHO: crate::rpc::Who = crate::rpc::Who::#who;
                type Request = #top_request;
                type Response = #top_response;
                type Reply = #reply;
                type Error = #error;

                fn request(self) -> #top_request {
                    let inner = Request::#name(self);
                    #wrap_request
                }

                fn reply(response: #top_response) -> Option<Result<#reply, #error>> {
                    match #unwrap {
                        Response::#name(result) => Some(result),
                        _ => None,
                    }
                }

                fn respond(result: Result<#reply, #error>) -> #top_response {
                    let inner = Response::#name(result);
                    #wrap_response
                }
            }
        }
    });

    let handlers = format_ident!("Handlers");
    Ok(quote! {
        #(#structs)*

        /// What can be asked.
        #derives
        #vis enum Request {
            #(#names(#names)),*
        }

        /// What is answered, in the order of [`Request`].
        #derives
        #vis enum Response {
            #(#names(Result<#replies, #error>)),*
        }

        #(#impls)*

        /// Whatever can answer every call of the group.
        #vis trait #handlers: #(crate::rpc::Handler<#names> +)* {}

        impl<H: #(crate::rpc::Handler<#names> +)*> #handlers for H {}

        impl Request {
            /// Hands the request to `handler`, and wraps its answer.
            pub async fn dispatch<H: #handlers + Sync>(self, handler: &H) -> Response {
                match self {
                    #(Request::#names(call) => Response::#names(handler.call(call).await)),*
                }
            }
        }
    })
}
