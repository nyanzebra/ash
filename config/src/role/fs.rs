use serde::{Deserialize, Serialize};

use super::AllowList;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub allow: AllowList<String>,
    pub deny: AllowList<String>,
}
