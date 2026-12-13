//! What an administrator can do, as typed calls. The command line (`admin`)
//! and the web page (`web`) both go through here, so they cannot drift apart.

use anyhow::Result;
use api::{account, session, token};
use ash_types::{AccountId, Role};
use broto_buff::Call;

use crate::{
    admin::connect,
    profile::{Info, Profile},
};

/// An authd that `ash admin` can reach with the profile's admin certificate.
/// Every call opens its own connection: a page that stays open for hours must
/// not hold one, and the certificate is checked again each time.
pub(crate) struct Remote {
    pub(crate) profile: Profile,
    pub(crate) info: Info,
}

impl Remote {
    pub(crate) fn new(profile: Profile, info: Info) -> Self {
        Self { profile, info }
    }

    /// Makes one call on a connection of its own.
    pub(crate) async fn call<T>(&self, call: T) -> Result<T::Reply>
    where
        T: Call<Request = api::Request, Response = api::Response, Error = ash_types::Reason>,
    {
        connect(&self.profile, &self.info).await?.call(call).await
    }

    /// Reads every page of a list: `page` makes the call for the page after
    /// the cursor and takes the items and the next cursor out of its answer.
    async fn pages<T, K, I>(
        &self,
        call: impl Fn(Option<K>) -> T,
        page: impl Fn(T::Reply) -> (I, Option<K>),
    ) -> Result<Vec<I::Item>>
    where
        T: Call<Request = api::Request, Response = api::Response, Error = ash_types::Reason>,
        I: IntoIterator,
    {
        let mut items = vec![];
        let mut after = None;
        loop {
            let (page, next) = page(self.call(call(after)).await?);
            items.extend(page);
            match next {
                Some(next) => after = Some(next),
                None => return Ok(items),
            }
        }
    }

    pub(crate) async fn accounts(&self) -> Result<Vec<account::Summary>> {
        self.pages(
            |after| account::List { after },
            |page| (page.accounts.into_inner(), page.next),
        )
        .await
    }

    pub(crate) async fn tokens(&self) -> Result<Vec<token::Entry>> {
        self.pages(
            |after| token::List { after },
            |page| (page.tokens.into_inner(), page.next),
        )
        .await
    }

    pub(crate) async fn sessions(
        &self,
        account_id: Option<AccountId>,
        role: Option<Role>,
    ) -> Result<Vec<session::Entry>> {
        self.pages(
            |after| session::List {
                account_id,
                role: role.clone(),
                after,
            },
            |page| (page.sessions.into_inner(), page.next),
        )
        .await
    }
}
