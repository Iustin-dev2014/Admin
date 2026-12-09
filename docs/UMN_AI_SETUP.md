# UMN AI provider configuration

The optional AI integration is configured only on the Admin repository. The
provider key is never copied to Minecraft Hosting and is never returned by the
Admin API.

## Add the two repository secrets

In GitHub, open **Iustin-dev2014/Admin → Settings → Secrets and variables →
Actions → New repository secret** and create both:

- `UMN_AI_API_PROVIDER`: exactly one of `ChatGPT`, `Gemini`, `Claude`, or `Grok`.
- `UMN_AI_API_KEY`: the API key created in that provider's developer console.

Both values are optional. If either secret is missing, the Admin startup
validation step is skipped and the assistant remains unavailable. If the
provider name is anything other than the four exact values, or the key cannot
make a minimal generation request, the workflow reports the provider's error
(with the key redacted) and leaves AI disabled.

After adding or changing either secret, rerun **UMN Admin Node V-2.0** (or push
the Admin deployment trigger) so the Admin process receives the new environment.

## Provider model defaults

- ChatGPT: `gpt-6.2-sol`
- Gemini: `gemini-3.8-flash`
- Claude: `claude-haiku-5-5`
- Grok: `grok-4.6`

## Security boundaries

- Secrets are read only by the Admin workflow and Admin API process.
- Minecraft Hosting sends authenticated chat requests to the private Admin
  Tailscale API. It never receives either provider secret.
- The model receives sanitized technical documentation and the current
  instance's non-secret context, not credentials, cookies, tokens, private keys,
  or other users' private data.
- Any mutating action is presented in the Hosting UI and requires an explicit
  per-action **Allow** confirmation. Email sending is limited to the Owner's
  active UMN Mailbox and the full recipients, subject, and body are shown before
  confirmation.
