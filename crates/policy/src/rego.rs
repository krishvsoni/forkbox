use regorus::Engine;
use serde::Serialize;
use serde::de::DeserializeOwned;

pub(crate) struct Rule {
    engine: Engine,
    path: &'static str,
}

impl Rule {
    pub(crate) fn parse(name: &str, rego: String, path: &'static str) -> Result<Self, String> {
        let mut engine = Engine::new();
        engine.set_strict_builtin_errors(true);
        engine
            .add_policy(name.to_owned(), rego)
            .map_err(|error| error.to_string())?;
        Ok(Self { engine, path })
    }

    pub(crate) fn evaluate<Decision: DeserializeOwned>(
        &self,
        input: &impl Serialize,
    ) -> Result<Decision, String> {
        let input = serde_json::to_string(input).map_err(|error| error.to_string())?;
        let mut engine = self.engine.clone();
        engine
            .set_input_json(&input)
            .map_err(|error| error.to_string())?;
        let value = engine
            .eval_rule(self.path.to_owned())
            .map_err(|error| error.to_string())?;
        let json = value.to_json_str().map_err(|error| error.to_string())?;
        serde_json::from_str(&json).map_err(|error| error.to_string())
    }
}
