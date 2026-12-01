// Fixture of scripts/design-lint.sh: each line that ends with an "expect"
// comment must give that rule. This file is not compiled.

fn view() -> Div {
    let tone = hex(0x0a_84ff); // expect: color
    let edge = hex_alpha(0xff_ffff, 0.5); // expect: color
    let glow = hsla(0.0, 0.0, 1.0, 0.5); // expect: color
    let fill = rgb(0x11_1111); // expect: color
    let title = div().text_size(px(24.0)); // expect: font
    let small = div().text_sm(); // expect: font
    let gap = div().gap(px(6.0)); // expect: size
    let width = div().w(px(140.0)); // expect: size
    let corner = div().rounded(px(12.0)); // expect: radius
    let shorthand = div().rounded_md(); // expect: radius
    let quad = Corners::all(px(4.0)); // expect: radius
    let slide = Duration::from_millis(200); // expect: duration
    let fade = Duration::from_secs_f32(0.3); // expect: duration
    // design-lint: allow()
    let empty_reason = div().gap(px(2.0)); // expect: size
    // A marker two lines above permits nothing.
    // design-lint: allow(the marker of the line above)

    let far = div().gap(px(5.0)); // expect: size
    div()
}
