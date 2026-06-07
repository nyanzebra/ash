use proc_macro::TokenStream;
use quote::quote;
use syn::{Data, DeriveInput, Fields, parse_macro_input};

/// Implements `From` and `Into` for a wrapper struct.
#[proc_macro_derive(Furl)]
pub fn furl_derive(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let name = &input.ident;

    let inner_ty = match &input.data {
        Data::Struct(s) => match &s.fields {
            Fields::Unnamed(f) if f.unnamed.len() == 1 => f.unnamed.first().unwrap().ty.clone(),
            _ => panic!("Wrapper only supports tuple structs with a single field"),
        },
        _ => panic!("Wrapper only supports structs"),
    };

    let is_string = furl::is_string_type(&inner_ty);

    let expanded = if is_string {
        quote! {
            impl #name {
                pub fn new(inner: String) -> Self {
                    Self(inner)
                }
                pub fn inner(&self) -> &str {
                    self.as_ref()
                }
                pub fn into_inner(self) -> String {
                    self.0
                }
            }
            impl From<String> for #name {
                fn from(inner: String) -> Self {
                    Self::new(inner)
                }
            }
            impl From<#name> for String {
                fn from(wrapper: #name) -> Self {
                    wrapper.into_inner()
                }
            }
            impl From<&str> for #name {
                fn from(s: &str) -> Self {
                    Self(s.to_string())
                }
            }
            impl AsRef<str> for #name {
                fn as_ref(&self) -> &str {
                    &self.0
                }
            }
        }
    } else {
        quote! {
            impl #name {
                pub fn new(inner: #inner_ty) -> Self {
                    Self(inner)
                }
                pub fn inner(&self) -> &#inner_ty {
                    &self.0
                }
                pub fn into_inner(self) -> #inner_ty {
                    self.0
                }
            }
            impl From<#inner_ty> for #name {
                fn from(inner: #inner_ty) -> Self {
                    Self::new(inner)
                }
            }
            impl From<#name> for #inner_ty {
                fn from(wrapper: #name) -> Self {
                    wrapper.into_inner()
                }
            }
        }
    };

    TokenStream::from(expanded)
}

mod furl {
    use syn::{Type, TypePath};

    pub(crate) fn is_string_type(ty: &Type) -> bool {
        if let Type::Path(TypePath { path, .. }) = ty {
            path.segments
                .last()
                .map(|s| s.ident == "String")
                .unwrap_or(false)
        } else {
            false
        }
    }
}
