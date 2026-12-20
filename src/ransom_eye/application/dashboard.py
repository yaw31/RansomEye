"""Escaped, local, read-only HTML snapshot. No server or response controls."""
from html import escape
import json
import os
from pathlib import Path
import tempfile

from ransom_eye.features.window_builder import FEATURE_NAMES

LABELS = ('Sampled entropy', 'Modifications / second', 'Renames / second',
          'Extension changes / second', 'Unique files affected', 'Maximum process write increase')


def render(view):
    run = view['run']; incidents = view['incidents']; latest = incidents[0] if incidents else None
    cards = []
    for name, label in zip(FEATURE_NAMES, LABELS):
        value = latest['features'][name] if latest else None
        shown = 'Unavailable' if value is None else f'{value:,.3f}' if isinstance(value, float) else f'{value:,}'
        unit = ' bytes' if name == 'max_process_write_io_increase' and value is not None else ''
        cards.append(f'<article class="metric"><span>{escape(label)}</span><strong>{escape(shown + unit)}</strong></article>')
    rows = []
    for item in incidents:
        reasons = item['measurement']['reasons'] + item['decision_reasons']
        rows.append('<tr><td>'+escape(item['timestamp'])+'</td><td><span class="badge">'+escape(item['operational_state'])+'</span></td><td>'+
                    escape(item['measurement']['status'])+'</td><td>'+escape(' '.join(reasons))+'</td></tr>')
    details = ''
    if latest:
        details = '<p class="small">Latest window: '+escape(latest['window_id'])+' · Collector run: '+escape(latest['source_run_id'])+'</p>'
    detector_details = ''
    if latest and 'detectors' in latest:
        detector_details = '<section class="section"><h2>Independent detection evidence</h2>'
        for name, result in latest['detectors'].items():
            detector_details += '<details><summary>'+escape(name)+' - '+escape(result['status'])+'</summary><pre style="white-space:pre-wrap;overflow-wrap:anywhere">'+escape(json.dumps(result, indent=2))+'</pre></details>'
        detector_details += '</section>'
    if latest:
        detector_details += '<section class="section"><h2>Candidate attribution and response</h2><p>Observed account writes identify candidates only. Normal monitoring cannot authorize suspension.</p><pre style="white-space:pre-wrap;overflow-wrap:anywhere">'+escape(json.dumps({'attribution': latest['attribution'], 'response': latest['response']}, indent=2))+'</pre></section>'
    state = latest['operational_state'] if latest else 'Unknown'
    explanation = ' '.join(latest['decision_reasons']) if latest else 'Waiting for observation evidence.'
    if latest and any(result.get('provenance', {}).get('fixture') for result in latest.get('detectors', {}).values()):
        explanation = 'TEST CONFIGURATION: software fixtures, not real malware intelligence. ' + explanation
    return '''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>RansomEye · Monitoring evidence</title><style>
*{box-sizing:border-box}body{margin:0;background:#101820;color:#e5edf3;font:15px/1.55 system-ui,sans-serif}
main{max-width:1180px;margin:0 auto;padding:40px 28px}header{display:flex;justify-content:space-between;align-items:center;gap:24px}
h1{font-size:32px;margin:0;letter-spacing:-1px}h2{font-size:21px;margin:0 0 14px}.muted,.small,.metric span{color:#a9b9c8}.small{font-size:12px;overflow-wrap:anywhere}
.brand{color:#57d8bd;font-weight:700;letter-spacing:2px;font-size:12px}.status{border:1px solid #52616e;border-radius:20px;padding:7px 16px;font-size:12px}
.notice{margin:28px 0;padding:24px;border:1px solid #5f5341;border-left:4px solid #e7b875;border-radius:10px;background:#25251f}
.notice p{margin:8px 0 0}.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}.metric{padding:20px;background:#192530;border:1px solid #30414e;border-radius:10px}.metric span{font-size:13px;display:block}.metric strong{display:block;font-size:24px;margin-top:10px}
.section{margin-top:32px}.summary{display:flex;gap:24px;flex-wrap:wrap;margin:20px 0}.summary b{color:#57d8bd}.tablewrap{overflow:auto;border:1px solid #30414e;border-radius:10px}table{border-collapse:collapse;width:100%;min-width:660px;text-align:left;font-size:13px}th{color:#a9b9c8;background:#192530}td,th{padding:14px 16px;border-bottom:1px solid #30414e;vertical-align:top}td:first-child{white-space:nowrap}.badge{color:#f1c785;font-weight:600}footer{margin-top:28px;color:#a9b9c8;font-size:12px}@media(max-width:700px){.grid{grid-template-columns:1fr 1fr}header{align-items:flex-start;flex-direction:column}.metric strong{font-size:20px}main{padding:24px 16px}}
</style></head><body><main><header><div><div class="brand">RANSOMEYE / LOCAL PROTOTYPE</div><h1>Monitoring evidence</h1><div class="muted">Six behavioural measurements, with availability kept visible.</div></div><div class="status">'''+escape(run['status'])+'''</div></header>
<section class="notice"><h2>'''+escape(state)+''' — provisional evidence policy</h2><p>'''+escape(explanation)+'''</p><p>Models are unavailable. Configured independent indicators may produce findings; this policy has not been validated for detection effectiveness. No process response is attempted.</p></section>
<p class="small">Monitored directory: '''+escape(run['watch_path'])+'''</p><div class="summary"><span><b>'''+str(view['total'])+'''</b> stored windows</span><span><b>'''+str(view['incomplete'])+'''</b> with incomplete measurements</span><span>Collector protocol 0.8.0</span></div>
<section class="grid">'''+''.join(cards)+'''</section><section class="section"><h2>Recent observation records</h2><div class="tablewrap"><table><thead><tr><th>Time (UTC)</th><th>State</th><th>Measurements</th><th>Explanation</th></tr></thead><tbody>'''+(''.join(rows) or '<tr><td colspan="4">Waiting for the first complete window interval.</td></tr>')+'''</tbody></table></div>'''+details+'''</section>'''+detector_details+'''<footer>Read-only local snapshot · Refresh this file to see updates during collection. This prototype view has no account system; protected incident access and the final desktop interface remain planned.</footer></main></body></html>'''


def write_dashboard(path, view):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix='.dashboard-', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
            stream.write(render(view))
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
