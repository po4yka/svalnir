// Fixture of scripts/design-lint.sh: no line of this file gives a rule. This
// file is not compiled.

fn view(tokens: &Tokens) -> Div {
    let tone = to_hsla(tokens.brand);
    let title = div().text_size(TEXT_SCREEN_TITLE);
    let gap = div().gap(px(8.0)).p(px(16.0)).m(px(0.0)).px(px(24.0));
    let corner = div().rounded(PANEL_RADIUS).rounded_full();
    let wait = Duration::from_secs(30);
    let slide = motion::BASE;
    let hairline = div().h(px(1.0)); // design-lint: allow(a one-pixel rule)
    // design-lint: allow(the 6 px of the glow of DESIGN.md section 5)
    let glow = div().gap(px(6.0));
    // A literal in a comment is not code: px(7.0), hex(0x123456).
    let derived = Hsla {
        l: 0.5,
        ..tone
    };
    div()
}

#[cfg(test)]
mod tests {
    fn fixture() {
        let gap = px(7.0);
        let color = hex(0x12_3456);
        let wait = Duration::from_millis(5);
    }
}
