#[derive(Debug, Clone)]
pub struct Untrusted<T>(T);

impl<T> Untrusted<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }

    pub fn inspect(&self) -> &T {
        &self.0
    }

    pub fn into_untrusted_inner(self) -> T {
        self.0
    }
}
