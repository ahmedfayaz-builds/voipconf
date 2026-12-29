use rune::Icon;

/// Flat geometric handset + provisioning signal arcs (24x24 viewBox).
pub static BRAND_MARK: Icon = Icon {
    name: "voipconf-brand",
    view: 24.0,
    body: r#"<path d="M5.5 4.5h3.2l1.6 4.2-2.2 1.6a12.5 12.5 0 0 0 5.6 5.6l1.6-2.2 4.2 1.6v3.2a1.8 1.8 0 0 1-1.9 1.8C10.1 19.7 4.3 13.9 3.7 6.4A1.8 1.8 0 0 1 5.5 4.5z" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" fill="none"/><path d="M14.5 5.5a5.5 5.5 0 0 1 4 4M14.5 9a2 2 0 0 1 1.5 1.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" fill="none"/>"#,
};

pub static RADAR: Icon = Icon {
    name: "voipconf-radar",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="6" stroke="currentColor" stroke-width="1.5" fill="none"/><circle cx="8" cy="8" r="2.6" stroke="currentColor" stroke-width="1.5" fill="none"/><path d="M8 8l4.2-4.2" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>"#,
};

pub static KEY: Icon = Icon {
    name: "voipconf-key",
    view: 16.0,
    body: r#"<circle cx="5.5" cy="9.5" r="3" stroke="currentColor" stroke-width="1.5" fill="none"/><path d="M7.7 7.3L13 2M11 4l1.8 1.8M9.5 5.5L11 7" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>"#,
};

pub static TERMINAL: Icon = Icon {
    name: "voipconf-terminal",
    view: 16.0,
    body: r#"<path d="M3 4.5L6.5 8 3 11.5M8 11.5h5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

pub static LIST: Icon = Icon {
    name: "voipconf-list",
    view: 16.0,
    body: r#"<path d="M2.5 4h11M2.5 8h11M2.5 12h7" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>"#,
};

pub static SUN: Icon = Icon {
    name: "voipconf-sun",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="2.8" stroke="currentColor" stroke-width="1.5" fill="none"/><path d="M8 1.8v1.5M8 12.7v1.5M1.8 8h1.5M12.7 8h1.5M3.6 3.6l1.1 1.1M11.3 11.3l1.1 1.1M12.4 3.6l-1.1 1.1M4.7 11.3l-1.1 1.1" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>"#,
};

pub static MOON: Icon = Icon {
    name: "voipconf-moon",
    view: 16.0,
    body: r#"<path d="M13.2 9.8A5.4 5.4 0 0 1 6.2 2.8a5.5 5.5 0 1 0 7 7z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" fill="none"/>"#,
};

pub static EXTERNAL_LINK: Icon = Icon {
    name: "voipconf-external-link",
    view: 16.0,
    body: r#"<path d="M9.5 2.5h4v4M13.5 2.5L7.5 8.5M12 9v3.5a1 1 0 0 1-1 1H3.5a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1H7" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

pub static PHONE: Icon = Icon {
    name: "voipconf-phone",
    view: 16.0,
    body: r#"<path d="M3.5 3h2.2l1.1 2.8-1.5 1.1a8.2 8.2 0 0 0 3.8 3.8l1.1-1.5 2.8 1.1v2.2a1.2 1.2 0 0 1-1.3 1.2A10.6 10.6 0 0 1 2.3 4.3 1.2 1.2 0 0 1 3.5 3z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" fill="none"/>"#,
};

pub static SLIDERS: Icon = Icon {
    name: "voipconf-sliders",
    view: 16.0,
    body: r#"<path d="M2.5 4.5h11M2.5 11.5h11" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/><circle cx="5.5" cy="4.5" r="1.6" stroke="currentColor" stroke-width="1.5" fill="none"/><circle cx="10.5" cy="11.5" r="1.6" stroke="currentColor" stroke-width="1.5" fill="none"/>"#,
};

pub static CHEVRON_UP: Icon = Icon {
    name: "voipconf-chevron-up",
    view: 16.0,
    body: r#"<path d="M4 10l4-4 4 4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

pub static CHEVRON_DOWN: Icon = Icon {
    name: "voipconf-chevron-down",
    view: 16.0,
    body: r#"<path d="M4 6l4 4 4-4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
