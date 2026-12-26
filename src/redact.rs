use crate::secrets_providers::Substitution;
use jj_core::diff::{ContentDiff, DiffHunkKind};
use regex::Regex;
use std::collections::HashSet;

/// Shown in place of every secret
const REDACTED: &str = "<REDACTED>";

/// Hides injected secrets in a rendered file and in the file it replaces
pub struct Redactor {
    redacted_rendered: String,
    /// Secret values with the template text that produced them, longest value first
    secrets: Vec<(String, String)>,
    /// Patterns matching a template line with any values in its secret slots, each with that line's slots redacted
    secret_lines: Vec<(Regex, String)>,
}

impl Redactor {
    /// Prepare to hide the secrets that `substitutions` injected into `template`
    pub fn new(template: &str, substitutions: &[Substitution]) -> Self {
        // Collect the secret values, longest first
        let mut secrets: Vec<(String, String)> = substitutions
            .iter()
            .filter(|substitution| !substitution.value.is_empty())
            .map(|substitution| (substitution.value.clone(), template[substitution.span.clone()].to_owned()))
            .collect();
        secrets.sort_by_key(|(value, _)| std::cmp::Reverse(value.len()));

        // Build a pattern for every template line holding a secret (they never span lines)
        let mut secret_lines = Vec::new();
        let mut line_start = 0;
        for line in template.split_inclusive('\n') {
            let line_end = line_start + line.trim_end_matches('\n').len();
            let spans: Vec<_> = substitutions.iter().map(|substitution| &substitution.span).filter(|span| span.start >= line_start && span.end <= line_end).collect();
            if !spans.is_empty() {
                let mut pattern = "^".to_string();
                let mut hidden = String::new();
                let mut literal_start = line_start;
                for span in spans {
                    pattern.push_str(&regex::escape(&template[literal_start..span.start]));
                    pattern.push_str("(.*)");
                    hidden.push_str(&template[literal_start..span.start]);
                    hidden.push_str(REDACTED);
                    literal_start = span.end;
                }
                pattern.push_str(&regex::escape(&template[literal_start..line_end]));
                pattern.push('$');
                hidden.push_str(&template[literal_start..line_end]);
                secret_lines.push((Regex::new(&pattern).expect("Pattern is built from escaped literals"), hidden));
            }
            line_start += line.len();
        }

        // The redacted rendered file is the template with every reference hidden
        let mut redacted_rendered = String::with_capacity(template.len());
        let mut copied_up_to = 0;
        for substitution in substitutions {
            redacted_rendered.push_str(&template[copied_up_to..substitution.span.start]);
            redacted_rendered.push_str(REDACTED);
            copied_up_to = substitution.span.end;
        }
        redacted_rendered.push_str(&template[copied_up_to..]);

        Self { redacted_rendered, secrets, secret_lines }
    }

    /// The rendered file with every secret replaced by `<REDACTED>`
    pub fn redacted_rendered(&self) -> &str {
        &self.redacted_rendered
    }

    /// Hide current and older secrets in the file being replaced
    pub fn redact_existing(&self, existing: &str) -> String {
        // Secrets that haven't changed are hidden wherever they appear
        let mut redacted = existing.to_string();
        for (value, _) in &self.secrets {
            redacted = redacted.replace(value, REDACTED);
        }

        // Older secrets can only sit in lines that differ from the redacted rendered file,
        // so look for them hunk by hunk
        let rendered_lines: HashSet<&str> = self.redacted_rendered.lines().collect();
        ContentDiff::by_line([redacted.as_str(), self.redacted_rendered.as_str()])
            .hunks()
            .map(|hunk| {
                let existing_text = std::str::from_utf8(hunk.contents[0]).expect("Line hunks split UTF-8 text at newlines");
                let rendered_text = std::str::from_utf8(hunk.contents[1]).expect("Line hunks split UTF-8 text at newlines");
                match hunk.kind {
                    DiffHunkKind::Matching => existing_text.to_owned(),
                    DiffHunkKind::Different => self.redact_changed(existing_text, rendered_text, &rendered_lines),
                }
            })
            .collect()
    }

    /// Hide older secrets in existing lines that a diff pairs with some redacted rendered lines
    fn redact_changed(&self, existing_text: &str, rendered_text: &str, rendered_lines: &HashSet<&str>) -> String {
        // Replaced lines hold older secrets, unless every secret slot is already hidden
        if rendered_text.matches(REDACTED).count() > existing_text.matches(REDACTED).count() {
            // An older secret may span lines, so match the replacement's whole shape with any
            // text in its slots
            let pattern = rendered_text.split(REDACTED).map(regex::escape).collect::<Vec<_>>().join("(?s:.*)");
            if Regex::new(&format!(r"\A{pattern}\z")).expect("Pattern is built from escaped literals").is_match(existing_text) {
                return rendered_text.to_owned();
            }

            // Otherwise the template changed around its secrets too, so nothing shows where
            // they are and every line is hidden
            return existing_text
                .split_inclusive('\n')
                .map(|line| format!("{REDACTED}{}", if line.ends_with('\n') { "\n" } else { "" }))
                .collect();
        }

        // Hide the secret slots of other lines that are shaped like a line with secrets
        existing_text
            .split_inclusive('\n')
            .map(|line| {
                let content = line.strip_suffix('\n').unwrap_or(line);
                match self.secret_lines.iter().find(|(pattern, _)| pattern.is_match(content)) {
                    Some((_, hidden)) if !rendered_lines.contains(content) => format!("{hidden}{}", &line[content.len()..]),
                    _ => line.to_string(),
                }
            })
            .collect()
    }

    /// Template text of the secrets whose values don't appear in the existing file, since redaction hides those changes
    pub fn changed_secrets(&self, existing: &str) -> Vec<&str> {
        let mut changed: Vec<&str> =
            self.secrets.iter().filter(|(value, _)| !existing.contains(value.as_str())).map(|(_, reference)| reference.as_str()).collect();
        changed.sort_unstable();
        changed.dedup();
        changed
    }
}
