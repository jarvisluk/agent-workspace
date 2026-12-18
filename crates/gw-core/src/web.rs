//! Minimal OAuth 2.1 approval HTML page matching the dark UI in `src/oauth-provider.ts`.

/// Escape HTML special characters (`&`, `<`, `>`, `"`, `'`).
pub fn html_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Parameters for rendering the OAuth 2.1 owner-password consent form.
pub struct AuthorizeFormParams<'a> {
    pub error: Option<&'a str>,
    pub client_name: &'a str,
    pub scopes: &'a [String],
    pub resource: Option<&'a str>,
    pub fields: &'a [(&'a str, Option<&'a str>)],
}

/// Render the dark-themed OAuth consent HTML page.
pub fn render_authorize_form(params: &AuthorizeFormParams<'_>) -> String {
    let scope_text = if params.scopes.is_empty() {
        "gemini-workspace".to_string()
    } else {
        params.scopes.join(" ")
    };
    let resource_text = params
        .resource
        .unwrap_or("Gemini Workspace MCP endpoint");

    let error_html = match params.error {
        Some(err) => format!(r#"<p class="error">{}</p>"#, html_escape(err)),
        None => String::new(),
    };

    let mut hidden_fields = String::new();
    for (name, value) in params.fields {
        if let Some(val) = value {
            if !hidden_fields.is_empty() {
                hidden_fields.push('\n');
            }
            hidden_fields.push_str(&format!(
                r#"        <input type="hidden" name="{}" value="{}" />"#,
                html_escape(name),
                html_escape(val)
            ));
        }
    }

    format!(
        r#"<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Connect Gemini Workspace</title>
    <style>
      body {{ font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }}
      main {{ max-width: 440px; margin: 12vh auto; padding: 32px; background: #111827; border: 1px solid #334155; border-radius: 18px; box-shadow: 0 24px 80px rgba(0,0,0,.35); }}
      h1 {{ margin: 0 0 12px; font-size: 28px; }}
      p {{ line-height: 1.5; color: #cbd5e1; }}
      dl {{ padding: 16px; background: #020617; border-radius: 12px; }}
      dt {{ color: #94a3b8; font-size: 12px; text-transform: uppercase; letter-spacing: .06em; }}
      dd {{ margin: 4px 0 12px; word-break: break-word; }}
      label {{ display: block; margin: 18px 0 8px; font-weight: 600; }}
      input {{ box-sizing: border-box; width: 100%; padding: 12px 14px; border-radius: 10px; border: 1px solid #475569; background: #020617; color: #e2e8f0; font-size: 16px; }}
      button {{ margin-top: 18px; width: 100%; border: 0; border-radius: 10px; padding: 12px 14px; font-weight: 700; color: #020617; background: #38bdf8; cursor: pointer; }}
      .error {{ color: #fecaca; background: #7f1d1d; border-radius: 10px; padding: 10px 12px; }}
      .warning {{ color: #fde68a; }}
    </style>
  </head>
  <body>
    <main>
      <h1>Connect Gemini Workspace</h1>
      <p class="warning">Only approve this if you are intentionally connecting your own ChatGPT or MCP client to this local machine.</p>
      {error_html}
      <dl>
        <dt>Client</dt><dd>{client_name}</dd>
        <dt>Scope</dt><dd>{scope_text}</dd>
        <dt>Resource</dt><dd>{resource_text}</dd>
      </dl>
      <form method="post">
{hidden_fields}
        <label for="owner_token">Owner password</label>
        <input id="owner_token" name="owner_token" type="password" autocomplete="current-password" autofocus required />
        <button type="submit">Authorize Gemini Workspace</button>
      </form>
    </main>
  </body>
</html>"#,
        error_html = error_html,
        client_name = html_escape(params.client_name),
        scope_text = html_escape(&scope_text),
        resource_text = html_escape(resource_text),
        hidden_fields = hidden_fields,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escape_escapes_all_special_chars() {
        assert_eq!(
            html_escape(r#"<script>alert("x" & 'y')</script>"#),
            "&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;"
        );
    }

    #[test]
    fn render_authorize_form_includes_dark_ui_and_escaped_fields() {
        let scopes = vec!["gemini-workspace".to_string()];
        let fields = [
            ("response_type", Some("code")),
            ("client_id", Some("cid-<1>")),
            ("state", None),
        ];
        let html = render_authorize_form(&AuthorizeFormParams {
            error: Some("Bad <password>"),
            client_name: "Test \"Client\"",
            scopes: &scopes,
            resource: Some("http://127.0.0.1:7676/mcp"),
            fields: &fields,
        });

        assert!(html.contains("background: #0f172a"));
        assert!(html.contains("Connect Gemini Workspace"));
        assert!(html.contains(r#"<p class="error">Bad &lt;password&gt;</p>"#));
        assert!(html.contains("Test &quot;Client&quot;"));
        assert!(html.contains(r#"name="client_id" value="cid-&lt;1&gt;""#));
        assert!(!html.contains(r#"name="state""#));
    }
}
