use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::quote;
use syn::{Data, DeriveInput, parse_macro_input};

fn proto_crate() -> TokenStream2 {
    if std::env::var("CARGO_CRATE_NAME").as_deref() == Ok("proto") {
        quote! { crate }
    } else {
        quote! { ::proto }
    }
}

#[proc_macro_derive(Encode)]
pub fn derive_encode(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let name = &input.ident;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();
    let krate = proto_crate();

    let body = match &input.data {
        Data::Struct(s) => {
            let stmts = encode::struct_encode_stmts(&s.fields);
            quote! {
                let mut total = 0usize;
                #(#stmts)*
                Ok(total)
            }
        }
        Data::Enum(e) => {
            let arms: Vec<_> = e
                .variants
                .iter()
                .enumerate()
                .map(|(idx, variant)| {
                    let discriminant = idx as u8;
                    let ident = &variant.ident;
                    encode::enum_encode_arm(name, ident, &variant.fields, discriminant, &krate)
                })
                .collect();

            quote! {
                let mut total = 0usize;
                match self {
                    #(#arms),*
                }
                Ok(total)
            }
        }
        Data::Union(_) => panic!("Encode derive does not support unions"),
    };

    quote! {
        impl #impl_generics Encode for #name #ty_generics #where_clause {
            async fn encode<W>(&self, writer: &mut W) -> #krate::Result<usize>
            where
                W: ::tokio::io::AsyncWrite + Unpin,
            {
                #body
            }
        }
    }
    .into()
}

#[proc_macro_derive(Decode)]
pub fn derive_decode(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let name = &input.ident;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();
    let krate = proto_crate();

    let body = match &input.data {
        Data::Struct(s) => {
            let (stmts, construction) = decode::struct_decode_stmts(&s.fields, &krate);
            quote! {
                #(#stmts)*
                Ok(#name #construction)
            }
        }
        Data::Enum(e) => {
            let variant_count = e.variants.len();

            let arms: Vec<_> = e
                .variants
                .iter()
                .enumerate()
                .map(|(idx, variant)| {
                    let discriminant = idx as u8;
                    let ident = &variant.ident;
                    decode::enum_decode_arm(name, ident, &variant.fields, discriminant, &krate)
                })
                .collect();

            quote! {
                let discriminant = <u8 as #krate::Decode>::decode(reader).await?;
                match discriminant {
                    #(#arms),*,
                    other => Err(#krate::Error::invalid_discriminant(
                        other,
                        #variant_count,
                    )),
                }
            }
        }
        Data::Union(_) => panic!("Decode derive does not support unions"),
    };

    quote! {
        impl #impl_generics Decode for #name #ty_generics #where_clause {
            async fn decode<R>(reader: &mut R) -> #krate::Result<Self>
            where
                Self: Sized,
                R: ::tokio::io::AsyncRead + Unpin,
            {
                #body
            }
        }
    }
    .into()
}

mod decode {
    use proc_macro2::TokenStream as TokenStream2;
    use quote::quote;
    use syn::Fields;

    pub(crate) fn struct_decode_stmts(
        fields: &Fields,
        krate: &TokenStream2,
    ) -> (Vec<TokenStream2>, TokenStream2) {
        match fields {
            Fields::Named(named) => {
                let stmts: Vec<_> = named
                    .named
                    .iter()
                    .map(|f| {
                        let ident = f.ident.as_ref().unwrap();
                        let ty = &f.ty;
                        quote! { let #ident = <#ty as #krate::Decode>::decode(reader).await?; }
                    })
                    .collect();
                let field_names: Vec<_> = named
                    .named
                    .iter()
                    .map(|f| f.ident.as_ref().unwrap())
                    .collect();
                (stmts, quote! { { #(#field_names),* } })
            }
            Fields::Unnamed(unnamed) => {
                let vars: Vec<syn::Ident> = (0..unnamed.unnamed.len())
                    .map(|i| syn::Ident::new(&format!("f{i}"), proc_macro2::Span::call_site()))
                    .collect();
                let stmts: Vec<_> = unnamed
                    .unnamed
                    .iter()
                    .zip(&vars)
                    .map(|(f, var)| {
                        let ty = &f.ty;
                        quote! { let #var = <#ty as #krate::Decode>::decode(reader).await?; }
                    })
                    .collect();
                (stmts, quote! { ( #(#vars),* ) })
            }
            Fields::Unit => (vec![], quote! {}),
        }
    }

    /// Generates one match arm of `match discriminant` inside `decode`.
    ///
    ///   Unit:    `0 => Ok(Foo::Bar)`
    ///   Named:   `0 => { let x = Decode::decode(reader)?; Ok(Foo::Bar { x })
    /// }`   Unnamed: `0 => { let f0 = Decode::decode(reader)?;
    /// Ok(Foo::Bar(f0)) }`
    pub(crate) fn enum_decode_arm(
        enum_name: &syn::Ident,
        variant: &syn::Ident,
        fields: &Fields,
        discriminant: u8,
        krate: &TokenStream2,
    ) -> TokenStream2 {
        match fields {
            Fields::Unit => quote! {
                #discriminant => Ok(#enum_name::#variant)
            },
            Fields::Named(named) => {
                let stmts: Vec<_> = named
                    .named
                    .iter()
                    .map(|f| {
                        let ident = f.ident.as_ref().unwrap();
                        let ty = &f.ty;
                        quote! { let #ident = <#ty as #krate::Decode>::decode(reader).await?; }
                    })
                    .collect();
                let bindings: Vec<_> = named
                    .named
                    .iter()
                    .map(|f| f.ident.as_ref().unwrap())
                    .collect();
                quote! {
                    #discriminant => {
                        #(#stmts)*
                        Ok(#enum_name::#variant { #(#bindings),* })
                    }
                }
            }
            Fields::Unnamed(unnamed) => {
                let vars: Vec<syn::Ident> = (0..unnamed.unnamed.len())
                    .map(|i| syn::Ident::new(&format!("f{i}"), proc_macro2::Span::call_site()))
                    .collect();
                let stmts: Vec<_> = unnamed
                    .unnamed
                    .iter()
                    .zip(&vars)
                    .map(|(f, var)| {
                        let ty = &f.ty;
                        quote! { let #var = <#ty as #krate::Decode>::decode(reader).await?; }
                    })
                    .collect();
                quote! {
                    #discriminant => {
                        #(#stmts)*
                        Ok(#enum_name::#variant(#(#vars),*))
                    }
                }
            }
        }
    }
}

mod encode {
    use proc_macro2::TokenStream as TokenStream2;
    use quote::quote;
    use syn::Fields;

    pub(crate) fn struct_encode_stmts(fields: &Fields) -> Vec<TokenStream2> {
        let krate = super::proto_crate();
        match fields {
            Fields::Named(named) => named
                .named
                .iter()
                .map(|f| {
                    let ident = f.ident.as_ref().unwrap();
                    quote! { total += #krate::Encode::encode(&self.#ident, writer).await?; }
                })
                .collect(),
            Fields::Unnamed(unnamed) => unnamed
                .unnamed
                .iter()
                .enumerate()
                .map(|(i, _)| {
                    let idx = syn::Index::from(i);
                    quote! { total += #krate::Encode::encode(&self.#idx, writer).await?; }
                })
                .collect(),
            Fields::Unit => vec![],
        }
    }
    /// Generates one match arm of `match self` inside `encode`.
    ///
    ///   Unit:    `Foo::Bar        => { total += (0u8).encode(writer)?; }`
    ///   Named:   `Foo::Bar { x } => { total += (0u8).encode(writer)?; total +=
    /// x.encode(writer)?; }`   Unnamed: `Foo::Bar(f0)   => { total +=
    /// (0u8).encode(writer)?; total += f0.encode(writer)?; }`
    pub(crate) fn enum_encode_arm(
        enum_name: &syn::Ident,
        variant: &syn::Ident,
        fields: &Fields,
        discriminant: u8,
        krate: &TokenStream2,
    ) -> TokenStream2 {
        // The discriminant encode statement is the same for all three field styles.
        let disc_stmt = quote! {
            total += #krate::Encode::encode(&(#discriminant as u8), writer).await?;
        };

        match fields {
            Fields::Unit => quote! {
                #enum_name::#variant => { #disc_stmt }
            },
            Fields::Named(named) => {
                let bindings: Vec<_> = named
                    .named
                    .iter()
                    .map(|f| f.ident.as_ref().unwrap())
                    .collect();
                let field_stmts = bindings.iter().map(|b| {
                    quote! { total += #krate::Encode::encode(#b, writer).await?; }
                });
                quote! {
                    #enum_name::#variant { #(#bindings),* } => {
                        #disc_stmt
                        #(#field_stmts)*
                    }
                }
            }
            Fields::Unnamed(unnamed) => {
                let vars: Vec<syn::Ident> = (0..unnamed.unnamed.len())
                    .map(|i| syn::Ident::new(&format!("f{i}"), proc_macro2::Span::call_site()))
                    .collect();
                let field_stmts = vars.iter().map(|v| {
                    quote! { total += #krate::Encode::encode(#v, writer).await?; }
                });
                quote! {
                    #enum_name::#variant(#(#vars),*) => {
                        #disc_stmt
                        #(#field_stmts)*
                    }
                }
            }
        }
    }
}
