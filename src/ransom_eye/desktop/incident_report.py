"""Bounded local incident snapshots, never a corpus training export."""
import hashlib
from html import escape
import json
import os
from pathlib import Path
import stat

from ransom_eye.application.storage import encode
from ransom_eye.features.window_builder import FEATURE_NAMES
from ransom_eye.models.availability import DIAGNOSTIC_SCHEMA, summary as model_summary
from . import report_formats

MAX_WINDOWS = 100
MAX_NOTES = 1000
MAX_SUMMARY_ROWS = 5000
MAX_BYTES = 16 * 1024 * 1024
SCHEMA = 'ransomeye-incident-report/1'
# D-055: version 2 stores each alert's plain facts, as the desktop words them; every format prints those first.
# An administrator's report keeps the recorded evidence (technical details); a standard user's has none.
SCHEMA_PLAIN = 'ransomeye-incident-report/2'
AUDIENCES = ('admin', 'standard')
PLAIN_KEYS = {'window_id', 'timestamp', 'local_time', 'state', 'program', 'pid', 'files_changed', 'example_files',
              'clues', 'action', 'model_score', 'readings', 'readings_sentence', 'review', 'fixture'}
FILES = ('report.json', 'report.html', 'manifest.json')


def digest(raw):return hashlib.sha256(raw).hexdigest()


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)+'\n').encode('utf-8')


def shown(value):return 'Unavailable' if value is None else str(value)


def summary_section(report):
    """A chatbot report's summary table (D-021); absent from incident-only reports, which stay byte-identical."""
    if report.get('summary') is None:return ''
    body=''.join(f'<tr><td>{escape(section)}</td><th scope="row">{escape(item)}</th><td>{escape(value)}</td></tr>'
                 for section,item,value in report['summary'])
    return f'<section><h2>Summary</h2><table><tbody>{body}</tbody></table></section>'


def plain_pairs(plain,audience='admin'):
    """One alert's plain facts as (label, value) rows, shared by HTML, PDF and DOCX (D-055). Standard users
    are not shown model scores anywhere in the desktop, so their reports leave the row out."""
    program=plain['program'] or 'An unidentified program'
    happened=(f"{program} changed {plain['files_changed']} file{'s' if plain['files_changed']!=1 else ''}"
              if isinstance(plain['files_changed'],int) else f'{program} was the most active program')
    score=plain['model_score']
    admin=audience=='admin'  # D-098: a standard user's report has no file names or clues, as Incidents shows them
    rows=[('What happened',happened),
          *([('Example files',', '.join(plain['example_files']) or 'None recorded'),
             ('Clues found',', '.join(plain['clues']) or 'None')] if admin else []),
          ('Action taken',plain['action']),
          *([('Model score','Not scored' if score is None else f'{score:.2f} (Suspicious from 0.50, Malicious from 0.80)')]
            if audience=='admin' else []),
          ('Readings',f"{plain['readings']}. {plain['readings_sentence']}"),
          ('Review',plain['review'])]
    if plain['fixture']:rows.append(('Test fixture','yes: the finding came from a configured test fixture'))
    return rows


def plain_title(index,plain):
    return f"{index}. {plain['state']} alert · {plain['local_time']}"


def header_pairs(report):
    """Version 2 report details in plain words."""
    count=len(report['incidents'])
    return [('Created',report['created_local']),('Created by',report['created_by']),
            ('Alerts in this report',str(count)),
            ('Private review notes','included' if report['include_private_notes'] else 'not included'),
            ('Technical details','included' if report['audience']=='admin' else 'not included (standard user)'),
            ('Report ID',report['report_id'])]


def render_plain(report):
    def text(value):return escape(shown(value))
    def table(pairs):
        return '<table><tbody>'+''.join(f'<tr><th scope="row">{text(a)}</th><td>{text(b)}</td></tr>' for a,b in pairs)+'</tbody></table>'
    sections=[]
    for index,entry in enumerate(report['incidents'],1):
        plain=entry['plain']
        parts=[f'<section><h2>{text(plain_title(index,plain))}</h2>',table(plain_pairs(plain,report["audience"]))]
        if entry.get('standards'):
            parts.append('<h3>Framework mapping</h3>'+table([(f"{i['framework']} {i['id']} · {i['name']}",i['why'])
                                                              for i in entry['standards']]))
        if report['include_private_notes']:
            parts.append('<h3>Review notes</h3>'+(''.join(
                f'<article class="note"><b>{text(e["actor"])} · {text(e["previous_status"])} → {text(e["status"])}</b>'
                f'<pre>{text(e["note"])}</pre></article>' for e in entry['review_events']) or '<p>No review notes.</p>'))
        if report['audience']=='admin':
            evidence=entry['evidence']
            parts.append('<details><summary>Technical details</summary>'+table(
                [('Window ID',evidence['window_id']),('Recorded state',evidence['operational_state']),
                 ('Measurement',evidence['measurement']['status']),('Response',evidence['response']['status']),
                 ('Evidence SHA-256',entry['source_evidence_sha256'])])
                +f'<pre>{text(json.dumps(evidence,indent=2,ensure_ascii=False,allow_nan=False))}</pre></details>')
        parts.append('</section>')
        sections.append(''.join(parts))
    return ('''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>RansomEye incident report</title><style>
*{box-sizing:border-box}body{margin:0;color:#172c3a;background:#edf2f5;font:16px/1.55 system-ui,sans-serif}
main{max-width:960px;margin:auto;padding:32px}h1{font-size:30px;margin:6px 0}h2{font-size:20px}h3{font-size:16px;margin-top:22px}
header,section{background:white;padding:24px;margin-bottom:22px;border:1px solid #cedbe2;border-radius:8px}
.brand{font-weight:700;color:#14636b;letter-spacing:2px;font-size:12px}.notice{padding:14px;border-left:4px solid #c28321;background:#fff6df}
table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:8px;border-bottom:1px solid #dae1e6;overflow-wrap:anywhere;vertical-align:top}
th{font-weight:600;width:28%}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:12px/1.5 ui-monospace,monospace}
summary{cursor:pointer;font-weight:600;margin-top:20px}footer{font-size:13px}
@media(max-width:640px){main{padding:12px}header,section{padding:16px}th{width:40%}}
@media print{body{background:white;font-size:11pt}main{max-width:none;padding:0}header,section{border:none;padding:0}section{break-before:page}details{display:none}}
</style></head><body><main><header><div class="brand">RANSOMEYE</div><h1>RansomEye incident report</h1>'''
            +table(header_pairs(report))+
            '''<p class="notice">Recorded facts from RansomEye, not a new diagnosis, a training data release or a measure of detection effectiveness. A closed review does not mean benign or contained.</p></header>'''
            +summary_section(report)+''.join(sections)+
            '''<footer>Selected alerts only. Checksums in a verification copy detect changes, not who wrote the report.</footer></main></body></html>''').encode('utf-8')


def render(report):
    if report.get('schema')==SCHEMA_PLAIN:return render_plain(report)
    def text(value):return escape(shown(value))
    sections=[]
    for entry in report['incidents']:
        evidence=entry['evidence'];review=entry['review']
        features=''.join(f'<tr><th scope="row">{text(name)}</th><td>{text(evidence["features"][name])}</td></tr>' for name in FEATURE_NAMES)
        models=''.join(f'<tr><th scope="row">{text(name)}</th><td>{text(evidence["model"].get(name))}</td></tr>'
                       for name in ('status','rf_probability','xgboost_probability','ensemble_probability'))
        # Old reports must reproduce byte-for-byte. Add the explanation only to
        # records that carry the new versioned diagnostics; never migrate evidence.
        diagnostics=evidence['model'].get('diagnostics')
        model_explanation=''
        if isinstance(diagnostics,dict) and diagnostics.get('schema')==DIAGNOSTIC_SCHEMA:
            model_explanation='<p>'+text(model_summary(evidence['model']))+'</p>'
        # D-049: the framework mapping, only for reports exported with one, so older reports stay byte-identical.
        mapping=''
        if 'standards' in entry:
            mapping='<h3>Framework mapping</h3><table><tbody>'+''.join(
                f'<tr><th scope="row">{text(item["framework"])} {text(item["id"])} · {text(item["name"])}</th><td>{text(item["why"])}</td></tr>'
                for item in entry['standards'])+'</tbody></table>'
        notes='<p>Private review history excluded.</p>'
        if report['include_private_notes']:
            notes='<h3>Private administrator review history</h3>'+(''.join(
                f'<article class="note"><b>Revision {text(event["revision"])} · {text(event["actor"])}</b>'
                f'<p>{text(event["previous_status"])} → {text(event["status"])}</p><pre>{text(event["note"])}</pre></article>'
                for event in entry['review_events']) or '<p>No review events recorded.</p>')
        sections.append(f'''<section><h2>Window {text(evidence['window_id'])}</h2>
<dl><dt>Observed time</dt><dd>{text(evidence['timestamp'])}</dd><dt>Collector run</dt><dd>{text(evidence['source_run_id'])}</dd>
<dt>Recorded detection state</dt><dd>{text(evidence['operational_state'])}</dd><dt>Measurement availability</dt><dd>{text(evidence['measurement']['status'])}</dd>
<dt>Recorded fixture flag</dt><dd>{text(evidence.get('fusion',{}).get('fixture_evidence'))}</dd>
<dt>Human review</dt><dd>{text(review['status'])} · revision {text(review['revision'])}</dd>
<dt>Recorded response</dt><dd>{text(evidence['response']['status'])}</dd><dt>Evidence SHA-256</dt><dd class="hash">{text(entry['source_evidence_sha256'])}</dd></dl>
<h3>Six recorded features</h3><table><tbody>{features}</tbody></table>
<h3>Recorded model evidence</h3>{model_explanation}<table><tbody>{models}</tbody></table>{mapping}{notes}
<details><summary>Complete recorded technical evidence</summary><pre>{text(json.dumps(evidence,indent=2,ensure_ascii=False,allow_nan=False))}</pre></details></section>''')
    return ('''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>RansomEye incident report</title><style>
*{box-sizing:border-box}body{margin:0;color:#172c3a;background:#edf2f5;font:16px/1.55 system-ui,sans-serif}
main{max-width:1050px;margin:auto;padding:32px}h1{font-size:32px;margin:6px 0}h2{font-size:21px;overflow-wrap:anywhere}h3{font-size:17px;margin-top:24px}
header,section{background:white;padding:26px;margin-bottom:24px;border:1px solid #cedbe2;border-radius:8px}.brand{font-weight:700;color:#14636b;letter-spacing:2px;font-size:12px}
.notice{padding:16px;border-left:4px solid #c28321;background:#fff6df}dl{display:grid;grid-template-columns:210px 1fr;gap:8px}dt{font-weight:600}dd{margin:0;overflow-wrap:anywhere}
table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:8px;border-bottom:1px solid #dae1e6;overflow-wrap:anywhere}th{font-weight:500;width:65%}
pre{white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.5 ui-monospace,monospace}.note{border-top:1px solid #dae1e6;padding-top:12px}.hash{font:12px/1.6 ui-monospace,monospace}summary{cursor:pointer;font-weight:600;margin-top:24px}footer{font-size:13px}
@media(max-width:640px){main{padding:12px}header,section{padding:16px}dl{grid-template-columns:1fr}dd{margin-bottom:8px}}
@media print{body{background:white;font-size:11pt}main{max-width:none;padding:0}header,section{border:none;border-radius:0;padding:0}section{break-before:page}table tr,.note{break-inside:avoid}details{display:none}}
</style></head><body><main><header><div class="brand">RANSOMEYE / LOCAL APPLICATION REPORT</div><h1>Selected incident evidence</h1>
<p>Report '''+text(report['report_id'])+' · '+text(report['created_at'])+'<br>Exported by '+text(report['created_by'])+' · '+str(len(report['incidents']))+''' selected window(s).</p>
<p class="notice">This is a snapshot of recorded prototype evidence, not a training release or an effectiveness result. Missing measurements remain unavailable. Human review closure does not mean benign or contained. Exporting does not authorize process response.</p>
<p>Technical details may contain local paths. Private review history: '''+('included' if report['include_private_notes'] else 'excluded')+'''. Once exported, files are governed by filesystem access, not desktop account roles.</p></header>'''+summary_section(report)+''.join(sections)+
'''<footer>Selected windows only; no claim of complete run coverage. JSON retains the complete included evidence; technical details are omitted from the print layout. Checksums detect changes relative to this bundle's manifest, not source authenticity or ground truth.</footer></main></body></html>''').encode('utf-8')


def prepare(report,fmt=None):
    """Bundle files. With `fmt` (csv, pdf or docx, D-019) the bundle also holds that
    file, regenerated from report.json on verification; without it the bundle is
    byte-for-byte the original version-1 layout."""
    payload=json_bytes(report)
    if len(payload)>MAX_BYTES:raise ValueError('Selected report exceeds the 16 MiB limit')
    html=render(report)
    files={'report.json':payload,'report.html':html}
    manifest={'schema':'ransomeye-incident-report-manifest/1','report_id':report['report_id']}
    if fmt is not None:
        files.update(report_formats.outputs(report,fmt))
        manifest={'schema':'ransomeye-incident-report-manifest/2','report_id':report['report_id'],'format':fmt}
    manifest['files']={name:{'sha256':digest(raw),'bytes':len(raw)} for name,raw in files.items()}
    files['manifest.json']=json_bytes(manifest)
    if sum(map(len,files.values()))>MAX_BYTES:raise ValueError('Selected report exceeds the 16 MiB limit')
    return files


class Bundle:
    """Exclusive directory and fixed files. Rollback deletes only our own outputs."""
    def __init__(self,parent,report_id,name=None):
        self.parent=Path(parent).resolve();self.path=self.parent/(name or 'ransomeye-report-'+report_id)
        self.created=False;self.files=[]

    def write(self,files):
        self.path.mkdir(exist_ok=False);self.created=True
        # Manifest is last; partial output is not a valid bundle.
        for name in [name for name in files if name!='manifest.json']+['manifest.json']:
            path=self.path/name
            with path.open('xb') as stream:
                self.files.append(path)
                stream.write(files[name]);stream.flush();os.fsync(stream.fileno())
        return self.path

    def rollback(self):
        if not self.created:return
        if self.path.is_symlink() or self.path.resolve().parent!=self.parent:
            raise OSError('Incomplete report directory changed; cleanup refused')
        for path in reversed(self.files):path.unlink(missing_ok=True)
        self.path.rmdir()


def _read(path,limit):
    info=path.lstat()
    if (path.is_symlink() or getattr(info,'st_file_attributes',0)&0x400
            or not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>limit):
        raise ValueError('Invalid report file')
    with path.open('rb') as stream:raw=stream.read(limit+1)
    if len(raw)>limit:raise ValueError('Report file exceeds its size limit')
    return raw


def _json(raw):
    def pairs(items):
        value={}
        for key,item in items:
            if key in value:raise ValueError('Duplicate report key')
            value[key]=item
        return value
    def invalid(value):raise ValueError('Invalid JSON number: '+value)
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)


def read_verified_bundle(folder):
    """Return the same in-memory bytes' verified data, without a second JSON read.

    Consumers must still distinguish integrity from authenticity and ground truth.
    """
    folder=Path(folder)
    if folder.is_symlink() or getattr(folder.lstat(),'st_file_attributes',0)&0x400:
        raise ValueError('Linked report directory refused')
    manifest_raw=_read(folder/'manifest.json',16384)
    names=_names(_json(manifest_raw))
    if {p.name for p in folder.iterdir()}!={*names,'manifest.json'}:
        raise ValueError('Incomplete, unexpected or invalid report files')
    return _verified(manifest_raw,{name:_read(folder/name,MAX_BYTES) for name in names})


def verify_files(files):
    """verify_bundle() for the files prepare() returned, before anything is written (D-055)."""
    manifest_raw=files['manifest.json']
    names=_names(_json(manifest_raw))
    if set(files)!={*names,'manifest.json'}:raise ValueError('Incomplete, unexpected or invalid report files')
    return _verified(manifest_raw,{name:files[name] for name in names})['verification']


def _names(manifest):
    fmt=manifest.get('format') if manifest.get('schema')=='ransomeye-incident-report-manifest/2' else None
    required={*FILES[:2],*([report_formats.FORMATS[fmt]] if fmt in report_formats.FORMATS else [])}
    names=sorted(manifest['files'])  # summary.csv may follow a CSV export (D-021); checked against report.json below
    if (not required<=set(names) or not set(names)<=required|({'summary.csv'} if fmt=='csv' else set())
            or manifest['schema']!=('ransomeye-incident-report-manifest/2' if fmt else 'ransomeye-incident-report-manifest/1')):
        raise ValueError('Incomplete, unexpected or invalid report files')
    return names


def _verified(manifest_raw,contents):
    manifest=_json(manifest_raw)
    fmt=manifest.get('format') if manifest.get('schema')=='ransomeye-incident-report-manifest/2' else None
    names=sorted(contents)
    size=len(manifest_raw)
    for name in names:
        raw=contents[name];expected=manifest['files'][name];size+=len(raw)
        if len(raw)>MAX_BYTES or digest(raw)!=expected['sha256'] or len(raw)!=expected['bytes']:
            raise ValueError('Report checksum mismatch')
    if size>MAX_BYTES:raise ValueError('Report exceeds the 16 MiB limit')
    report=_json(contents['report.json'])
    summary=report.get('summary')
    if summary is not None and (not isinstance(summary,list) or len(summary)>MAX_SUMMARY_ROWS
            or any(not isinstance(row,list) or len(row)!=3 or any(not isinstance(c,str) for c in row) for row in summary)):
        raise ValueError('Invalid report summary')
    plain_layout=report['schema']==SCHEMA_PLAIN
    if (report['schema'] not in (SCHEMA,SCHEMA_PLAIN) or report['report_id']!=manifest['report_id']
            or report['training_release'] is not False
            or report['purpose']!='APPLICATION_INCIDENT_REVIEW' or type(report['include_private_notes']) is not bool
            or not (0 if summary is not None else 1)<=len(report['incidents'])<=MAX_WINDOWS
            or (plain_layout and (report.get('audience') not in AUDIENCES or not isinstance(report.get('created_local'),str)
                                  or (report['audience']=='standard' and report['include_private_notes'])))):
        raise ValueError('Invalid incident report')
    seen=set();notes=0
    for entry in report['incidents']:
        if plain_layout:
            _check_plain(entry['plain'])
            if report['audience']=='standard':
                review=entry['review'];window_id=entry['plain']['window_id']
                if (set(entry)!={'plain','review','standards'} or window_id in seen or set(review)!={'status','reviewed'}
                        or review['status'] not in ('OPEN','ACKNOWLEDGED','CLOSED') or type(review['reviewed']) is not bool):
                    raise ValueError('Invalid standard-user report entry')
                seen.add(window_id);_check_mapping(entry['standards'])
                continue
            if entry['plain']['window_id']!=entry['evidence']['window_id']:raise ValueError('Plain facts name another window')
        evidence=entry['evidence'];window_id=evidence['window_id'];review=entry['review']
        if (window_id in seen or digest(encode(evidence).encode('utf-8'))!=entry['source_evidence_sha256']
                or review['window_id']!=window_id or review['evidence_sha256']!=entry['source_evidence_sha256']
                or type(review['revision']) is not int or review['revision']<0
                or review['status'] not in ('OPEN','ACKNOWLEDGED','CLOSED')):
            raise ValueError('Invalid source evidence binding')
        seen.add(window_id)
        _check_mapping(entry.get('standards',[]))
        if not report['include_private_notes'] and 'review_events' in entry:raise ValueError('Unexpected private review history')
        if report['include_private_notes']:
            events=entry['review_events'];notes+=len(events)
            if len(events)!=review['revision'] or notes>MAX_NOTES:raise ValueError('Incomplete or oversized private review history')
            for index,event in enumerate(events):
                if (event['revision']!=review['revision']-index or event['window_id']!=window_id
                        or event['evidence_sha256']!=entry['source_evidence_sha256']):
                    raise ValueError('Invalid private review binding')
    if render(report)!=contents['report.html']:raise ValueError('HTML does not match the recorded report')
    if fmt:
        expected=report_formats.outputs(report,fmt)
        if set(expected)!=set(names)-set(FILES[:2]) or any(expected[name]!=contents[name] for name in expected):
            raise ValueError(f'{fmt.upper()} does not match the recorded report')
    verification={'status':'VERIFIED','report_id':report['report_id'],'windows':len(seen),
                  'include_private_notes':report['include_private_notes'],'training_release':False,
                  **({'format':fmt} if fmt else {})}
    return {'verification':verification,'report':report,'bytes':size,
            'file_sha256':{**{name:digest(raw) for name,raw in contents.items()},
                           'manifest.json':digest(manifest_raw)}}


def _check_mapping(mapping):
    if (not isinstance(mapping,list) or len(mapping)>20 or any(not isinstance(item,dict) or set(item)!={'framework','id','name','why'}
            or any(not isinstance(v,str) or len(v)>300 for v in item.values()) for item in mapping)):
        raise ValueError('Invalid framework mapping')


def _check_plain(plain):
    """A version 2 alert's plain facts: the expected fields, types and sizes (D-055)."""
    def text(value,limit=600):return isinstance(value,str) and len(value)<=limit
    def names(value):return isinstance(value,list) and len(value)<=5 and all(text(v,260) for v in value)
    score=plain.get('model_score') if isinstance(plain,dict) else None
    if (not isinstance(plain,dict) or set(plain)!=PLAIN_KEYS
            or not all(text(plain[k],200) for k in ('window_id','timestamp','local_time','state','readings','review'))
            or not text(plain['action']) or not text(plain['readings_sentence'])
            or not (plain['program'] is None or text(plain['program'],260))
            or not (plain['pid'] is None or type(plain['pid']) is int)
            or not (plain['files_changed'] is None or type(plain['files_changed']) is int)
            or not names(plain['example_files']) or not names(plain['clues']) or type(plain['fixture']) is not bool
            or not (score is None or (type(score) in (int,float) and 0<=score<=1))):
        raise ValueError('Invalid plain report facts')


def visible_files(report,files,fmt):
    """The file(s) a person asked for, as {name suffix: bytes} (D-055): one file, except a CSV of a chatbot
    report with alerts, which also has its summary table."""
    if fmt is None:return {'.html':files['report.html']}
    if fmt!='csv':return {'.'+fmt:files[report_formats.FORMATS[fmt]]}
    if report.get('summary') is None:return {'.csv':files['report.csv']}
    if not report['incidents']:return {'.csv':files['summary.csv']}
    return {'.csv':files['report.csv'],' summary.csv':files['summary.csv']}


def verify_bundle(folder):
    """Read-only checksum/structure verification; never open HTML or execute it."""
    return read_verified_bundle(folder)['verification']
