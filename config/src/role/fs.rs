use serde::{Deserialize, Serialize};

use super::AllowList;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub allow: AllowList<String>,
    pub deny: AllowList<String>,
}
