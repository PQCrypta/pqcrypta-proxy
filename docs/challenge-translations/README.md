# Challenge page translations

The page a browser sees when the proxy asks it for a proof of work
(`[security.challenge]`) is shown in the language its `Accept-Language`
asks for, from the translations an operator configures
(`security.challenge.translations`, [CONFIG.md](../CONFIG.md)). This
directory holds translations anyone can use: [en.toml](en.toml) is the
English text and the template.

To add a language:

1. Copy `en.toml` to `<tag>.toml`, named by the language's BCP 47 tag
   (`de`, `fr`, `pt-BR`, `zh-Hant`).
2. Translate each value. Keep `{percent}` and `{seconds}` as they are, and
   set `dir = "rtl"` for a language written right to left.
3. Open a pull request. A reviewer who reads the language is asked to check
   it before it merges.

Each value is at most 1000 bytes, which the proxy checks when it loads a
configuration.
