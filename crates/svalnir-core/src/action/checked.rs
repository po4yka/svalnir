use std::ops::Deref;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub trait Check {
    type Error: std::fmt::Display;

    fn check(&self) -> Result<(), Self::Error>;
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Checked<T>(T);

impl<T: Check> Checked<T> {
    pub fn new(record: T) -> Result<Self, T::Error> {
        record.check()?;
        Ok(Self(record))
    }
}

impl<T> Checked<T> {
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for Checked<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Serialize> Serialize for Checked<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Check + Deserialize<'de>> Deserialize<'de> for Checked<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let record: T = T::deserialize(deserializer)?;
        Self::new(record).map_err(serde::de::Error::custom)
    }
}
