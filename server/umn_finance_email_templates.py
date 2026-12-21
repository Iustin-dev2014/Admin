"""Accessible, email-client-friendly UMN payment confirmation templates.

All user-supplied values are HTML-escaped. The templates intentionally include
a complete plain-language transaction summary and never include card PAN/CVV.
"""
from __future__ import annotations

import html
from datetime import datetime, timezone


def _e(value, fallback="—"):
    text = str(value if value not in (None, "") else fallback)
    return html.escape(text, quote=True)


def render_payment_email_html(product: str, success: bool, details: dict) -> str:
    """Render a detailed 100+ line HTML receipt/decline notice for UMN payments."""
    details = details if isinstance(details, dict) else {}
    product = str(product or "UMN").strip()[:80]
    status = "CONFIRMATĂ" if success else "NEFINALIZATĂ"
    status_label = "Plată confirmată" if success else "Plata nu a fost finalizată"
    title = ("Achiziția ta UMN este confirmată" if success
             else "Nu am putut finaliza plata UMN")
    accent = "#0f9f82" if success else "#c2413b"
    panel_bg = "#e9f8f3" if success else "#fff1ef"
    reason = _e(details.get("reason"), "Nu a fost furnizat un motiv suplimentar.")
    billing = details.get("billing_address")
    if isinstance(billing, dict):
        billing_parts = [billing.get(key) for key in
                         ("name", "street", "city", "region", "postal_code", "country")]
        billing_text = ", ".join(str(part).strip() for part in billing_parts if str(part or "").strip())
    else:
        billing_text = str(details.get("billing_address_text") or "")
    billing_text = _e(billing_text, "Nu a fost furnizată o adresă de facturare.")
    created = details.get("created_at")
    if isinstance(created, (int, float)):
        created_text = datetime.fromtimestamp(created, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    else:
        created_text = str(created or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"))
    rows = [
        ("Produs / serviciu", product),
        ("Comandă", details.get("order_id")),
        ("Factură", details.get("invoice")),
        ("Stare", status),
        ("Cont UMN", details.get("owner")),
        ("Instanță UMN", details.get("instance_id")),
        ("Valoare credit / pachet", details.get("quantity")),
        ("Capacitate inclusă", details.get("credits")),
        ("Destinatar", details.get("recipient")),
        ("Durată", details.get("duration")),
        ("Licență", details.get("license_id")),
        ("Valabilitate", details.get("expires")),
        ("Referință tranzacție", details.get("transaction")),
        ("Metodă", details.get("method") or "Sold virtual intern UMN"),
        ("Data înregistrării", created_text),
        ("Monedă de facturare", details.get("currency") or "RON"),
        ("Valoare", details.get("amount")),
    ]
    row_html = []
    for label, value in rows:
        if value in (None, ""):
            continue
        row_html.append(
            '<tr><th align="left" style="padding:11px 12px;border-bottom:1px solid #e6edf4;'
            'font-size:13px;color:#526174;font-weight:600;">' + _e(label) + '</th>'
            '<td align="right" style="padding:11px 12px;border-bottom:1px solid #e6edf4;'
            'font-size:13px;color:#142238;overflow-wrap:anywhere;">' + _e(value) + '</td></tr>'
        )
    if not row_html:
        row_html.append('<tr><td style="padding:12px;">Detaliile tranzacției nu sunt disponibile.</td></tr>')
    action_title = "Ce urmează" if success else "Ce poți verifica"
    action_text = (
        "Creditele sau licența sunt asociate contului UMN indicat în detaliile comenzii. "
        "Deschide pagina serviciului pentru a verifica soldul și starea livrării."
        if success else
        "Verifică soldul cardului virtual UMN, starea cardului, data expirării și datele introduse. "
        "Dacă debitarea pare să fi fost înregistrată, verifică Billing and Usage sau starea comenzii "
        "înainte de a iniția o nouă plată."
    )
    lines = [
        '<!doctype html>',
        '<html lang="ro">',
        '<head>',
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta name="color-scheme" content="light">',
        '<meta name="supported-color-schemes" content="light">',
        '<title>' + _e(title) + '</title>',
        '<style>',
        'html,body{margin:0;padding:0;width:100%;background:#eef2f7;}',
        'body{font-family:Arial,Helvetica,sans-serif;color:#142238;-webkit-text-size-adjust:100%;}',
        'table{border-collapse:collapse;border-spacing:0;}',
        'img{border:0;display:block;max-width:100%;}',
        'a{color:#1769d2;text-decoration:none;}',
        '.outer{width:100%;background:#eef2f7;padding:28px 12px;}',
        '.container{width:100%;max-width:680px;margin:0 auto;background:#ffffff;border-radius:20px;overflow:hidden;}',
        '.content{padding:30px 34px;}',
        '.muted{color:#64748b;}',
        '.small{font-size:12px;line-height:1.6;}',
        '@media only screen and (max-width:600px){',
        '.outer{padding:10px 6px!important;}',
        '.content{padding:22px 18px!important;}',
        '.hero-title{font-size:25px!important;}',
        '.summary-cell{display:block!important;width:100%!important;}',
        '}',
        '</style>',
        '</head>',
        '<body>',
        '<div style="display:none;max-height:0;overflow:hidden;opacity:0;">',
        _e(product) + ' · ' + _e(status_label) + ' · Comanda ' + _e(details.get("order_id")),
        '</div>',
        '<table role="presentation" width="100%" class="outer">',
        '<tr>',
        '<td align="center">',
        '<table role="presentation" width="100%" class="container">',
        '<tr>',
        '<td style="background:#0b1b31;padding:27px 34px;">',
        '<table role="presentation" width="100%">',
        '<tr>',
        '<td align="left">',
        '<div style="font-size:12px;letter-spacing:3px;color:#75e4ef;font-weight:800;">UMN · SECURE FINANCE</div>',
        '<div style="font-size:11px;letter-spacing:1px;color:#b8c8dc;margin-top:7px;">UNIFIED DIGITAL SERVICES</div>',
        '</td>',
        '<td align="right">',
        '<span style="display:inline-block;padding:8px 11px;border:1px solid #49627f;border-radius:20px;color:#dcecff;font-size:11px;">',
        'TRANSACTION NOTICE',
        '</span>',
        '</td>',
        '</tr>',
        '</table>',
        '</td>',
        '</tr>',
        '<tr>',
        '<td class="content">',
        '<div style="font-size:12px;letter-spacing:2px;color:#64748b;font-weight:700;">' + _e(product.upper()) + '</div>',
        '<h1 class="hero-title" style="font-size:30px;line-height:1.2;margin:13px 0 10px;color:#10243b;">',
        _e(title),
        '</h1>',
        '<p style="font-size:15px;line-height:1.7;color:#526174;margin:0 0 22px;">',
        ('Plata virtuală internă UMN a fost verificată și înregistrată cu succes.'
         if success else
         'Sistemul UMN nu a putut confirma finalizarea plății. Mai jos găsești informațiile disponibile.'),
        '</p>',
        '<table role="presentation" width="100%" style="margin:0 0 24px;">',
        '<tr>',
        '<td style="background:' + panel_bg + ';border-left:5px solid ' + accent + ';border-radius:12px;padding:17px 18px;">',
        '<div style="font-size:11px;letter-spacing:1.5px;font-weight:800;color:' + accent + ';">STATUS TRANZACȚIE</div>',
        '<div style="font-size:21px;font-weight:800;color:#142238;margin-top:7px;">' + _e(status_label) + '</div>',
        '<div style="font-size:13px;line-height:1.6;color:#526174;margin-top:6px;">',
        ('Înregistrarea comenzii a fost confirmată de serviciile Finance UMN.'
         if success else 'Nu considera plata reușită până când starea comenzii nu este confirmată în UMN.'),
        '</div>',
        '</td>',
        '</tr>',
        '</table>',
        '<h2 style="font-size:18px;margin:0 0 12px;color:#142238;">Rezumatul tranzacției</h2>',
        '<table role="presentation" width="100%" style="border:1px solid #e6edf4;border-radius:12px;overflow:hidden;">',
        *row_html,
        '</table>',
        '<h2 style="font-size:18px;margin:27px 0 10px;color:#142238;">Adresă de facturare</h2>',
        '<div style="padding:15px 16px;background:#f6f8fb;border:1px solid #e6edf4;border-radius:12px;',
        'font-size:13px;line-height:1.7;color:#405168;overflow-wrap:anywhere;">',
        billing_text,
        '</div>',
        '<h2 style="font-size:18px;margin:27px 0 10px;color:#142238;">' + _e(action_title) + '</h2>',
        '<p style="font-size:14px;line-height:1.8;color:#526174;margin:0 0 14px;">' + _e(action_text) + '</p>',
        '<table role="presentation" width="100%" style="margin:18px 0;">',
        '<tr>',
        '<td class="summary-cell" width="50%" valign="top" style="padding:12px;background:#f6f8fb;border-radius:10px;">',
        '<div style="font-size:11px;color:#64748b;font-weight:800;letter-spacing:1px;">IDENTIFICATOR COMANDĂ</div>',
        '<div style="font-size:13px;color:#142238;font-weight:700;overflow-wrap:anywhere;margin-top:7px;">' + _e(details.get("order_id")) + '</div>',
        '</td>',
        '<td width="10"></td>',
        '<td class="summary-cell" width="50%" valign="top" style="padding:12px;background:#f6f8fb;border-radius:10px;">',
        '<div style="font-size:11px;color:#64748b;font-weight:800;letter-spacing:1px;">NUMĂR FACTURĂ</div>',
        '<div style="font-size:13px;color:#142238;font-weight:700;overflow-wrap:anywhere;margin-top:7px;">' + _e(details.get("invoice")) + '</div>',
        '</td>',
        '</tr>',
        '</table>',
        '<h2 style="font-size:17px;margin:27px 0 10px;color:#142238;">Informații importante</h2>',
        '<ul style="padding-left:20px;margin:0;color:#526174;font-size:13px;line-height:1.9;">',
        '<li>Plățile UMN descrise aici folosesc exclusiv moneda virtuală internă UMN.</li>',
        '<li>Aceste notificări nu reprezintă un extras bancar sau o confirmare emisă de o bancă reală.</li>',
        '<li>Nu trimite nimănui numărul complet al cardului, CVV-ul, parole sau coduri de autentificare.</li>',
        '<li>UMN nu solicită prin e-mail date complete ale cardului sau parolele contului.</li>',
        '<li>Păstrează identificatorul comenzii și factura pentru verificări ulterioare.</li>',
        '</ul>',
        '<table role="presentation" width="100%" style="margin-top:25px;">',
        '<tr>',
        '<td style="padding:17px;background:#0f2036;border-radius:12px;color:#dce8f7;">',
        '<div style="font-size:12px;font-weight:800;letter-spacing:1px;color:#75e4ef;">AI / SHOP SUPPORT</div>',
        '<p style="font-size:13px;line-height:1.7;margin:8px 0 0;color:#dce8f7;">',
        'Dacă ai nevoie de verificare manuală, contactează administratorul UMN la ',
        '<a href="mailto:admin@admin.umn.internal" style="color:#75e4ef;">admin@admin.umn.internal</a>.',
        '</p>',
        '<p style="font-size:12px;line-height:1.6;margin:8px 0 0;color:#aebfd3;">',
        'Include numărul comenzii și factura. Nu include datele cardului sau parole.',
        '</p>',
        '</td>',
        '</tr>',
        '</table>',
        '<hr style="border:0;border-top:1px solid #e6edf4;margin:28px 0 18px;">',
        '<p class="small muted" style="margin:0 0 8px;">',
        'Aceasta este o notificare automată generată de infrastructura UMN.',
        '</p>',
        '<p class="small muted" style="margin:0 0 8px;">',
        'Dacă nu ai inițiat această operațiune, nu continua nicio acțiune dintr-un mesaj neașteptat.',
        '</p>',
        '<p class="small muted" style="margin:0 0 8px;">',
        'Verifică starea direct în site-ul UMN pe care îl accesezi în mod obișnuit.',
        '</p>',
        '<p class="small muted" style="margin:0 0 8px;">',
        'Nu răspunde cu informații confidențiale la această notificare automată.',
        '</p>',
        '<p class="small muted" style="margin:0;">',
        '© UMN · Private Infrastructure · Toate drepturile rezervate.',
        '</p>',
        '</td>',
        '</tr>',
        '<tr>',
        '<td style="background:#f6f8fb;padding:18px 30px;text-align:center;">',
        '<div style="font-size:11px;line-height:1.7;color:#8290a3;">',
        'UMN · Monedă virtuală internă · Notificare informativă',
        '</div>',
        '<div style="font-size:10px;line-height:1.7;color:#9aa6b5;margin-top:4px;">',
        'Acest e-mail a fost trimis automat către adresa asociată contului UMN.',
        '</div>',
        '</td>',
        '</tr>',
        '</table>',
        '</td>',
        '</tr>',
        '</table>',
        '</body>',
        '</html>',
    ]
    if not success:
        # Keep the actual decline reason visible without ever implying a debit occurred.
        insert_at = lines.index('<h2 style="font-size:18px;margin:27px 0 10px;color:#142238;">Adresă de facturare</h2>')
        lines[insert_at:insert_at] = [
            '<div style="margin:18px 0;padding:15px;background:#fff7ed;border:1px solid #fed7aa;border-radius:12px;">',
            '<div style="font-size:12px;font-weight:800;letter-spacing:1px;color:#9a3412;">DETALIU REFUZ / EROARE</div>',
            '<p style="font-size:14px;line-height:1.7;color:#7c2d12;margin:7px 0 0;">' + reason + '</p>',
            '</div>',
        ]
    return "\n".join(lines)


def render_ai_credit_receipt_html(details: dict) -> str:
    return render_payment_email_html("UMN AI Credits", True, details)


def render_ai_credit_decline_html(details: dict) -> str:
    return render_payment_email_html("UMN AI Credits", False, details)


def render_shop_receipt_html(details: dict) -> str:
    return render_payment_email_html("UMN Shop", True, details)


def render_shop_decline_html(details: dict) -> str:
    return render_payment_email_html("UMN Shop", False, details)
