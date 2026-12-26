use console::Style;
use jj_core::diff::{ContentDiff, DiffHunk, DiffHunkKind};
use jj_core::files::{DiffLineHunkSide, DiffLineIterator, DiffLineNumber};
use std::io::{IsTerminal, Write};

/// Unchanged lines shown around each change, matching jj's default
const CONTEXT_LINES: usize = 3;

/// Most switches between removed and added words a change can have before it's shown as separate lines, matching jj's default
const MAX_INLINE_ALTERNATION: usize = 3;

const HEADER: Style = Style::new().yellow().force_styling(true);
const REMOVED: Style = Style::new().red().force_styling(true);
const ADDED: Style = Style::new().green().force_styling(true);

/// Print a diff in jj's color-words format
pub fn print_color_words(display_path: &str, existing: Option<&str>, rendered: &str) {
    // Print the header
    let mut printer = Printer { color: std::io::stdout().is_terminal(), output: Vec::new() };
    let header = if existing.is_some() { "Modified" } else { "Added" };
    printer.paint(&HEADER, format!("{header} regular file {display_path}:"));
    printer.end_line();

    // Show each changed region with some of the unchanged lines around it
    let mut line_number = DiffLineNumber { left: 1, right: 1 };
    let mut context: &[u8] = &[];
    let mut emitted = false;
    for hunk in ContentDiff::by_line([existing.unwrap_or_default(), rendered]).hunks() {
        match hunk.kind {
            DiffHunkKind::Matching => context = hunk.contents[0],
            DiffHunkKind::Different => {
                printer.context(context, if emitted { CONTEXT_LINES } else { 0 }, CONTEXT_LINES, &mut line_number);
                context = &[];
                emitted = true;
                printer.changed(hunk.contents[0], hunk.contents[1], &mut line_number);
            }
        }
    }
    printer.context(context, if emitted { CONTEXT_LINES } else { 0 }, 0, &mut line_number);
    let _ = std::io::stdout().write_all(&printer.output);
}

struct Printer {
    color: bool,
    output: Vec<u8>,
}

impl Printer {
    /// Write text in a style, or plainly when color is off, keeping a trailing newline unstyled
    fn paint(&mut self, style: &Style, text: impl AsRef<[u8]>) {
        let text = text.as_ref();
        let (body, newline) = text.strip_suffix(b"\n").map_or((text, &b""[..]), |body| (body, &b"\n"[..]));
        if self.color && !body.is_empty() {
            self.output.extend_from_slice(style.apply_to(String::from_utf8_lossy(body)).to_string().as_bytes());
        } else {
            self.output.extend_from_slice(body);
        }
        self.output.extend_from_slice(newline);
    }

    fn end_line(&mut self) {
        if !self.output.ends_with(b"\n") {
            self.output.push(b'\n');
        }
    }

    fn line_number(&mut self, left: Option<u32>, right: Option<u32>, is_context: bool) {
        // Show the number on each side, or leave a gap
        let dim = |style: Style| if is_context { style.dim() } else { style };
        match left {
            Some(number) => {
                self.paint(&dim(REMOVED), format!("{number:>4}"));
                self.output.push(b' ');
            }
            None => self.output.extend_from_slice(b"     "),
        }
        match right {
            Some(number) => {
                self.paint(&dim(ADDED), format!("{number:>4}"));
                self.output.extend_from_slice(b": ");
            }
            None => self.output.extend_from_slice(b"    : "),
        }
    }

    /// Print the first and last few unchanged lines, eliding the rest unless only one line would be hidden
    fn context(&mut self, context: &[u8], leading: usize, trailing: usize, line_number: &mut DiffLineNumber) {
        let mut lines = context.split_inclusive(|byte| *byte == b'\n');
        let leading_lines: Vec<&[u8]> = lines.by_ref().take(leading).collect();
        let mut trailing_lines: Vec<&[u8]> = lines.by_ref().rev().take(trailing + 1).collect();
        let skipped: u32 = lines.count().try_into().unwrap();
        self.context_lines(&leading_lines, line_number);
        if skipped > 0 {
            self.output.extend_from_slice(b"    ...\n");
            line_number.left += skipped;
            line_number.right += skipped;
            if trailing_lines.len() > trailing {
                trailing_lines.pop();
                line_number.left += 1;
                line_number.right += 1;
            }
        }
        trailing_lines.reverse();
        self.context_lines(&trailing_lines, line_number);
    }

    fn context_lines(&mut self, lines: &[&[u8]], line_number: &mut DiffLineNumber) {
        for line in lines {
            self.line_number(Some(line_number.left), Some(line_number.right), true);
            self.output.extend_from_slice(line);
            self.end_line();
            line_number.left += 1;
            line_number.right += 1;
        }
    }

    /// Print changed lines word by word, inline when that stays readable and color can tell the sides apart
    fn changed(&mut self, left: &[u8], right: &[u8], line_number: &mut DiffLineNumber) {
        let word_hunks: Vec<DiffHunk> = ContentDiff::by_word([left, right]).hunks().collect();
        let max_alternation = word_hunks
            .split_inclusive(|hunk| hunk.kind == DiffHunkKind::Matching && hunk.contents.iter().all(|side| side.contains(&b'\n')))
            .map(alternation)
            .max()
            .unwrap_or(0);
        if self.color && max_alternation <= MAX_INLINE_ALTERNATION {
            let mut diff_lines = DiffLineIterator::with_line_number(word_hunks.iter(), *line_number);
            for diff_line in diff_lines.by_ref() {
                self.line_number(
                    diff_line.has_left_content().then_some(diff_line.line_number.left),
                    diff_line.has_right_content().then_some(diff_line.line_number.right),
                    false,
                );
                for (side, text) in &diff_line.hunks {
                    let style = match side {
                        DiffLineHunkSide::Both => Style::new().force_styling(true),
                        DiffLineHunkSide::Left => REMOVED.underlined(),
                        DiffLineHunkSide::Right => ADDED.underlined(),
                    };
                    self.paint(&style, text);
                }
                self.end_line();
            }
            *line_number = diff_lines.next_line_number();
        } else {
            self.single_sided(&word_hunks, 0, &mut line_number.left);
            self.single_sided(&word_hunks, 1, &mut line_number.right);
        }
    }

    /// Print one side's lines of a change, with its changed words underlined
    fn single_sided(&mut self, word_hunks: &[DiffHunk], side: usize, line_number: &mut u32) {
        let color = if side == 0 { REMOVED } else { ADDED };
        let mut at_line_start = true;
        for hunk in word_hunks {
            let style = if hunk.kind == DiffHunkKind::Different { color.clone().underlined() } else { color.clone() };
            for token in hunk.contents[side].split_inclusive(|byte| *byte == b'\n') {
                if at_line_start {
                    let number = Some(*line_number);
                    if side == 0 { self.line_number(number, None, false) } else { self.line_number(None, number, false) }
                    *line_number += 1;
                }
                self.paint(&style, token);
                at_line_start = token.ends_with(b"\n");
            }
        }
        if !at_line_start {
            self.output.push(b'\n');
        }
    }
}

/// Count how often a change switches between removed and added words, as a measure of how hard it is to read inline
fn alternation(word_hunks: &[DiffHunk]) -> usize {
    let mut count = 0;
    let mut last_side = None;
    for hunk in word_hunks.iter().filter(|hunk| hunk.kind == DiffHunkKind::Different) {
        for side in 0..2 {
            if !hunk.contents[side].is_empty() && last_side != Some(side) {
                count += 1;
                last_side = Some(side);
            }
        }
    }
    count
}
