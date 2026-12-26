mod environment;
mod onepassword;

use anyhow::{Context, Result, ensure};
use regex::Regex;
use std::collections::HashMap;
use std::ops::Range;

pub use environment::Environment;
pub use onepassword::OnePassword;

/// A source of secrets, addressed in templates by `scheme://reference`
pub trait SecretProvider {
    /// URI scheme this provider handles, without the `://`
    fn scheme(&self) -> &'static str;

    /// Human-readable name for progress messages
    fn name(&self) -> &'static str;

    /// Look up a secret by everything after the `scheme://`
    fn resolve(&self, reference: &str) -> Result<String>;

    /// Look up several secrets, returning their values in order. Override this when one batched lookup is cheaper than many
    fn resolve_all(&self, references: &[&str]) -> Result<Vec<String>> {
        references
            .iter()
            .map(|reference| {
                self.resolve(reference)
                    .with_context(|| format!("Failed to resolve {}://{reference}", self.scheme()))
            })
            .collect()
    }
}

/// One secret reference in a template and the value it was replaced with
pub struct Substitution {
    /// Byte range of the reference, including any `{{ }}`, in the template
    pub span: Range<usize>,
    /// Secret value the reference resolved to
    pub value: String,
}

/// A template with every secret reference replaced by its value
pub struct Rendered {
    /// Rendered file contents
    pub text: String,
    /// Every reference that was replaced, in template order
    pub substitutions: Vec<Substitution>,
}

/// Renders templates by dispatching each secret reference to the provider registered for its scheme
pub struct Resolver {
    providers: HashMap<&'static str, Box<dyn SecretProvider>>,
    reference_pattern: Regex,
}

impl Resolver {
    /// References are recognized either enclosed in `{{ }}`, which allows any character but `}`,
    /// or bare, following 1Password's rules: not glued to a preceding word, and running over
    /// letters, digits, `-_./?` and inner spaces
    pub fn new(providers: impl IntoIterator<Item = Box<dyn SecretProvider>>) -> Self {
        let providers: HashMap<_, _> = providers
            .into_iter()
            .map(|provider| (provider.scheme(), provider))
            .collect();
        let schemes = providers
            .keys()
            .map(|scheme| regex::escape(scheme))
            .collect::<Vec<_>>()
            .join("|");
        let reference_pattern = Regex::new(&format!(
            r"\{{\{{[ \t]*(?<enclosed>(?:{schemes})://[^}}\n]*?)[ \t]*\}}\}}|(?<bare>(?:{schemes})://[A-Za-z0-9_./?-](?:[A-Za-z0-9 _./?-]*[A-Za-z0-9_./?-])?)"
        ))
        .expect("Reference pattern is built from escaped schemes");
        Self {
            providers,
            reference_pattern,
        }
    }

    /// Byte ranges of every secret reference in some text, paired with the URI each one names
    pub fn find_references<'text>(&self, text: &'text str) -> Vec<(Range<usize>, &'text str)> {
        self.reference_pattern
            .captures_iter(text)
            .filter_map(|captures| {
                let span = captures.get(0)?.range();
                if let Some(enclosed) = captures.name("enclosed") {
                    return Some((span, enclosed.as_str()));
                }
                let glued_to_word =
                    text[..span.start]
                        .chars()
                        .next_back()
                        .is_some_and(|previous| {
                            previous.is_ascii_alphanumeric() || "-+\\.".contains(previous)
                        });
                (!glued_to_word).then(|| (span.clone(), &text[span]))
            })
            .collect()
    }

    /// Replace every secret reference in a template, resolving each provider's distinct references in one batch
    /// and announcing each batch's provider name and size to `on_batch` first
    pub fn render(
        &self,
        template: &str,
        mut on_batch: impl FnMut(&str, usize),
    ) -> Result<Rendered> {
        // Find the scheme and reference of every secret in the template
        let references: Vec<_> = self
            .find_references(template)
            .into_iter()
            .map(|(span, uri)| {
                (
                    span,
                    uri.split_once("://")
                        .expect("Pattern only matches scheme:// URIs"),
                )
            })
            .collect();

        // Group distinct references by scheme, each batch in first-seen order
        let mut batches: HashMap<&str, Vec<&str>> = HashMap::new();
        for (_, (scheme, reference)) in &references {
            let batch = batches.entry(scheme).or_default();
            if !batch.contains(reference) {
                batch.push(reference);
            }
        }

        // Resolve each batch with its provider
        let mut resolved: HashMap<(&str, &str), String> = HashMap::new();
        for (scheme, batch) in batches {
            let provider = &self.providers[scheme];
            on_batch(provider.name(), batch.len());
            let values = provider.resolve_all(&batch)?;
            ensure!(
                values.len() == batch.len(),
                "{} returned {} values for {} references",
                provider.name(),
                values.len(),
                batch.len()
            );
            resolved.extend(
                batch
                    .into_iter()
                    .map(|reference| (scheme, reference))
                    .zip(values),
            );
        }

        // Splice the values into the template
        let mut text = String::with_capacity(template.len());
        let mut substitutions = Vec::with_capacity(references.len());
        let mut copied_up_to = 0;
        for (span, key) in references {
            let value = resolved[&key].clone();
            text.push_str(&template[copied_up_to..span.start]);
            text.push_str(&value);
            copied_up_to = span.end;
            substitutions.push(Substitution { span, value });
        }
        text.push_str(&template[copied_up_to..]);
        Ok(Rendered {
            text,
            substitutions,
        })
    }
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new([
            Box::new(OnePassword) as Box<dyn SecretProvider>,
            Box::new(Environment),
        ])
    }
}
