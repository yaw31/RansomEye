"""CSV, PDF and DOCX incident reports built from one report dict (D-019).

All three formats render the same rows from report.json, so they cannot
disagree. report.json stays the verifiable source: verification regenerates
the chosen format from it and compares bytes, so output must be deterministic
(fixed PDF and DOCX metadata and timestamps).
"""
import csv
from datetime import datetime
import io
import ntpath
import zipfile

from ransom_eye.features.window_builder import FEATURE_NAMES

FORMATS = {'csv': 'report.csv', 'pdf': 'report.pdf', 'docx': 'report.docx'}
COLUMNS = ('window_id', 'observed_at', 'state', 'measurement', 'response', 'response_detail',
           'top_writer', 'top_writer_pid', 'top_writer_trusted', 'affected_files', 'affected_file_names',
           'evidence_sources', 'ensemble_probability', 'rf_probability', 'xgboost_probability', 'policy',
           'fixture', 'review_status', 'review_revision', 'private_review_events', 'collector_run',
           *FEATURE_NAMES, 'evidence_sha256')
LABELS = {**{name: name.replace('_', ' ').capitalize() for name in COLUMNS},
          'window_id': 'Window ID', 'top_writer_pid': 'Top writer PID', 'rf_probability': 'RF probability',
          'xgboost_probability': 'XGBoost probability', 'evidence_sha256': 'Evidence SHA-256',
          'max_process_write_io_increase': 'Max process write I/O increase'}
SOURCES = ('hash', 'decoy', 'ransom_note', 'recovery', 'yara')
# D-055: version 2 reports lead with the plain facts the desktop shows; technical columns follow for administrators.
PLAIN_SCHEMA = 'ransomeye-incident-report/2'
PLAIN_COLUMNS = ('time', 'state', 'program', 'files_changed', 'example_files', 'clues_found', 'action_taken',
                 'model_score', 'readings', 'review', 'fixture', 'window_id')


def plain_row(plain):
    """One alert's plain facts as CSV cells."""
    return {'time': plain['local_time'], 'state': plain['state'], 'program': _text(plain['program']),
            'files_changed': _text(plain['files_changed']), 'example_files': '; '.join(plain['example_files']),
            'clues_found': '; '.join(plain['clues']) or 'None', 'action_taken': plain['action'],
            'model_score': '' if plain['model_score'] is None else f"{plain['model_score']:.3f}",
            'readings': plain['readings'], 'review': plain['review'], 'fixture': _text(plain['fixture']),
            'window_id': plain['window_id']}


def _text(value):
    """One display form for every format; missing stays empty, never zero."""
    if value is None:
        return ''
    if isinstance(value, bool):
        return 'yes' if value else 'no'
    return str(value)


def rows(report):
    """One flat row per window, in report order."""
    from .service import candidate_trusted, response_text  # The service imports this module.
    result = []
    for entry in report['incidents']:
        evidence, review = entry['evidence'], entry['review']
        response = evidence.get('response') or {}
        candidate = (evidence.get('attribution') or {}).get('candidate') or {}
        affected = evidence.get('affected_files') or {}
        model = evidence.get('model') or {}
        detail = response_text(evidence)
        row = {
            'window_id': evidence['window_id'], 'observed_at': evidence['timestamp'],
            'state': evidence['operational_state'], 'measurement': evidence['measurement']['status'],
            'response': response.get('status'),
            'response_detail': '' if detail == response.get('status') else detail,
            'top_writer': ntpath.basename(candidate.get('process_name') or '') or None,
            'top_writer_pid': (candidate.get('identity') or {}).get('pid'),
            'top_writer_trusted': candidate_trusted(evidence) if candidate else None,
            'affected_files': affected.get('count'),
            'affected_file_names': '; '.join(ntpath.basename(item.get('path') or '')
                                             for item in affected.get('files', [])) or None,
            'evidence_sources': '; '.join(name for name in SOURCES
                                          if (evidence.get('detectors') or {}).get(name, {}).get('findings')) or None,
            'ensemble_probability': model.get('ensemble_probability'),
            'rf_probability': model.get('rf_probability'), 'xgboost_probability': model.get('xgboost_probability'),
            'policy': 'provisional' if (evidence.get('fusion') or {}).get('provisional', True) else 'validated',
            'fixture': bool((evidence.get('fusion') or {}).get('fixture_evidence', False)),
            'review_status': review['status'], 'review_revision': review['revision'],
            'private_review_events': len(entry['review_events']) if report['include_private_notes'] else None,
            'collector_run': evidence.get('source_run_id'),
            **{name: (evidence.get('features') or {}).get(name) for name in FEATURE_NAMES},
            'evidence_sha256': entry['source_evidence_sha256'],
        }
        result.append({name: _text(row[name]) for name in COLUMNS})
    return result


def mapping_pairs(entry):
    """D-049: a window's framework mapping as (framework, why) pairs."""
    return [(f"{item['framework']} {item['id']} · {item['name']}", item['why']) for item in entry['standards']]


def header(report):
    """Report metadata shown before the rows in every format."""
    return [('Report ID', report['report_id']), ('Created', report['created_at']),
            ('Created by', report['created_by']), ('Windows', str(len(report['incidents']))),
            ('Private review notes included', _text(report['include_private_notes'])),
            ('Purpose', 'Incident review; not a training data release')]


def _guard(cell):
    # A spreadsheet must not run a recorded value as a formula.
    return "'" + cell if cell[:1] in ('=', '+', '-', '@', '\t', '\r') else cell


def to_csv(report):
    buffer = io.StringIO(newline='')
    writer = csv.writer(buffer, lineterminator='\r\n')
    if report.get('schema') == PLAIN_SCHEMA:
        admin = report['audience'] == 'admin'
        technical = [name for name in COLUMNS if name not in PLAIN_COLUMNS] if admin else []
        # Scores, and since D-098 file names and clues, are for administrators.
        plain = [name for name in PLAIN_COLUMNS if admin or name not in ('model_score', 'example_files', 'clues_found')]
        writer.writerow([*plain, *technical])
        extra = rows(report) if technical else [{} for _ in report['incidents']]
        for entry, row in zip(report['incidents'], extra):
            cells = plain_row(entry['plain'])
            writer.writerow([_guard(cells[name]) for name in plain] + [_guard(row[name]) for name in technical])
        return ('\ufeff' + buffer.getvalue()).encode('utf-8')
    writer.writerow(COLUMNS)
    for row in rows(report):
        writer.writerow([_guard(row[name]) for name in COLUMNS])
    return ('\ufeff' + buffer.getvalue()).encode('utf-8')  # BOM: Excel reads it as UTF-8


def summary_csv(report):
    """A chatbot report's summary table (D-021): one section, item and value per row."""
    buffer = io.StringIO(newline='')
    writer = csv.writer(buffer, lineterminator='\r\n')
    writer.writerow(('section', 'item', 'value'))
    for row in report['summary']:
        writer.writerow([_guard(cell) for cell in row])
    return ('\ufeff' + buffer.getvalue()).encode('utf-8')


def _created(report):
    return datetime.fromisoformat(report['created_at'])


def to_pdf(report):
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError as exc:
        raise ValueError('PDF export needs reportlab (pip install -r requirements.txt)') from exc
    from xml.sax.saxutils import escape
    styles = getSampleStyleSheet()
    small = styles['BodyText'].clone('small', fontSize=8, leading=10)
    grid = TableStyle([('GRID', (0, 0), (-1, -1), 0.25, colors.grey), ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                       ('BACKGROUND', (0, 0), (0, -1), colors.whitesmoke),
                       ('TOPPADDING', (0, 0), (-1, -1), 1.5), ('BOTTOMPADDING', (0, 0), (-1, -1), 1.5)])

    def table(pairs, widths=(52 * mm, 122 * mm)):  # One window fits one A4 page.
        cells = [[Paragraph(escape(cell), small) for cell in pair] for pair in pairs]
        return Table(cells, colWidths=widths, style=grid, hAlign='LEFT')
    story = [Paragraph('RansomEye incident report', styles['Title']), table(header(report)), Spacer(0, 6 * mm)]
    if report.get('summary') is not None:
        story += [Paragraph('Summary', styles['Heading2']),
                  table(report['summary'], widths=(34 * mm, 50 * mm, 90 * mm))]
    for index, (row, entry) in enumerate(zip(rows(report), report['incidents'])):
        if index or report.get('summary') is not None:
            story.append(PageBreak())
        story += [Paragraph(escape(f"Window {row['window_id']}"), styles['Heading2']),
                  table([(LABELS[name], row[name]) for name in COLUMNS])]
        if 'standards' in entry:  # D-049; only reports exported with a mapping have one
            story += [Spacer(0, 3 * mm), table(mapping_pairs(entry))]
    buffer = io.BytesIO()
    document = SimpleDocTemplate(buffer, pagesize=A4, title='RansomEye incident report',
                                 author='RansomEye', creator='RansomEye', subject=report['report_id'],
                                 invariant=1)  # Fixed IDs and dates: the same report gives the same bytes.
    document.build(story)
    return buffer.getvalue()


def to_pdf_plain(report):
    """Version 2 (D-055): report details, each alert in plain words, then its technical details (administrators)."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from xml.sax.saxutils import escape
    from .incident_report import header_pairs, plain_pairs, plain_title
    styles = getSampleStyleSheet()
    body = styles['BodyText'].clone('plain', fontSize=9.5, leading=12)
    tiny = styles['BodyText'].clone('tiny', fontSize=7, leading=8.5)
    note = styles['BodyText'].clone('note', fontSize=8.5, leading=11, textColor=colors.HexColor('#555555'))

    def grid(shade):
        return TableStyle([('GRID', (0, 0), (-1, -1), 0.25, colors.HexColor('#b8c4cc')), ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                           ('BACKGROUND', (0, 0), (0, -1), shade), ('TOPPADDING', (0, 0), (-1, -1), 2.5),
                           ('BOTTOMPADDING', (0, 0), (-1, -1), 2.5)])

    def table(pairs, style=body, widths=(42 * mm, 132 * mm), shade=colors.HexColor('#eef3f6')):
        cells = [[Paragraph(escape(cell), style) for cell in pair] for pair in pairs]
        return Table(cells, colWidths=widths, style=grid(shade), hAlign='LEFT')
    story = [Paragraph('RansomEye incident report', styles['Title']), table(header_pairs(report)), Spacer(0, 3 * mm),
             Paragraph('Recorded facts from RansomEye, not a new diagnosis, a training data release or a measure of '
                       'detection effectiveness. A closed review does not mean benign or contained.', note)]
    if report.get('summary') is not None:
        story += [Spacer(0, 5 * mm), Paragraph('Summary', styles['Heading2']),
                  table(report['summary'], widths=(34 * mm, 50 * mm, 90 * mm))]
    technical = rows(report) if report['audience'] == 'admin' else [None] * len(report['incidents'])
    for index, (entry, row) in enumerate(zip(report['incidents'], technical), 1):
        # The first alert follows the report details on page one; a summary or another alert starts a new page.
        story += [PageBreak() if index > 1 or report.get('summary') is not None else Spacer(0, 6 * mm),
                  Paragraph(escape(plain_title(index, entry['plain'])), styles['Heading2']),
                  table(plain_pairs(entry['plain'], report['audience']))]
        if entry.get('standards'):
            story += [Spacer(0, 3 * mm), Paragraph('Framework mapping', styles['Heading3']), table(mapping_pairs(entry))]
        if report['include_private_notes']:
            story += [Spacer(0, 3 * mm), Paragraph('Review notes', styles['Heading3']),
                      table([(f"{e['actor']} · {e['previous_status']} → {e['status']}", e['note'])
                             for e in entry['review_events']] or [('Review notes', 'None')])]
        if row is not None:
            story += [Spacer(0, 3 * mm), Paragraph('Technical details', styles['Heading3']),
                      table([(LABELS[name], row[name]) for name in COLUMNS], style=tiny, widths=(42 * mm, 132 * mm),
                            shade=colors.HexColor('#f6f6f6'))]
    buffer = io.BytesIO()
    document = SimpleDocTemplate(buffer, pagesize=A4, title='RansomEye incident report', author='RansomEye',
                                 creator='RansomEye', subject=report['report_id'], invariant=1)
    document.build(story)
    return buffer.getvalue()


def to_docx_plain(report):
    """Version 2 (D-055), as to_pdf_plain in Word."""
    import docx
    from .incident_report import header_pairs, plain_pairs, plain_title
    document = docx.Document()
    created = _created(report)
    properties = document.core_properties
    properties.title, properties.author, properties.last_modified_by = 'RansomEye incident report', 'RansomEye', 'RansomEye'
    properties.created = properties.modified = properties.last_printed = created
    properties.revision, properties.identifier = 1, report['report_id']
    document.add_heading('RansomEye incident report', level=0)

    def table(pairs, columns=2):
        grid = document.add_table(rows=0, cols=columns)
        grid.style = 'Table Grid'
        for pair in pairs:
            for cell, value in zip(grid.add_row().cells, pair):
                cell.text = value
    table(header_pairs(report))
    document.add_paragraph('Recorded facts from RansomEye, not a new diagnosis, a training data release or a measure '
                           'of detection effectiveness. A closed review does not mean benign or contained.')
    if report.get('summary') is not None:
        document.add_heading('Summary', level=1)
        table(report['summary'], columns=3)
    technical = rows(report) if report['audience'] == 'admin' else [None] * len(report['incidents'])
    for index, (entry, row) in enumerate(zip(report['incidents'], technical), 1):
        document.add_heading(plain_title(index, entry['plain']), level=1)
        table(plain_pairs(entry['plain'], report['audience']))
        if entry.get('standards'):
            document.add_heading('Framework mapping', level=2)
            table(mapping_pairs(entry))
        if report['include_private_notes']:
            document.add_heading('Review notes', level=2)
            table([(f"{e['actor']} · {e['previous_status']} → {e['status']}", e['note'])
                   for e in entry['review_events']] or [('Review notes', 'None')])
        if row is not None:
            document.add_heading('Technical details', level=2)
            table([(LABELS[name], row[name]) for name in COLUMNS])
    return _fixed_zip(document)


def _fixed_zip(document):
    buffer = io.BytesIO()
    document.save(buffer)
    # Zip entries carry the time of saving; fix them so the bytes are reproducible.
    source, output = zipfile.ZipFile(io.BytesIO(buffer.getvalue())), io.BytesIO()
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as target:
        for item in source.infolist():
            fixed = zipfile.ZipInfo(item.filename, date_time=(1980, 1, 1, 0, 0, 0))
            fixed.compress_type, fixed.external_attr = zipfile.ZIP_DEFLATED, 0o600 << 16
            target.writestr(fixed, source.read(item.filename))
    return output.getvalue()


def to_docx(report):
    try:
        import docx
    except ImportError as exc:
        raise ValueError('DOCX export needs python-docx (pip install -r requirements.txt)') from exc
    document = docx.Document()
    created = _created(report)
    properties = document.core_properties
    properties.title, properties.author, properties.last_modified_by = 'RansomEye incident report', 'RansomEye', 'RansomEye'
    properties.created = properties.modified = properties.last_printed = created
    properties.revision, properties.identifier = 1, report['report_id']
    document.add_heading('RansomEye incident report', level=0)

    def table(pairs, columns=2):
        grid = document.add_table(rows=0, cols=columns)
        grid.style = 'Table Grid'
        for pair in pairs:
            for cell, value in zip(grid.add_row().cells, pair):
                cell.text = value
    table(header(report))
    if report.get('summary') is not None:
        document.add_heading('Summary', level=1)
        table(report['summary'], columns=3)
    for row, entry in zip(rows(report), report['incidents']):
        document.add_heading(f"Window {row['window_id']}", level=2)
        table([(LABELS[name], row[name]) for name in COLUMNS])
        if 'standards' in entry:  # D-049
            document.add_heading('Framework mapping', level=3)
            table(mapping_pairs(entry))
    buffer = io.BytesIO()
    document.save(buffer)
    # Zip entries carry the time of saving; fix them so the bytes are reproducible.
    source, output = zipfile.ZipFile(io.BytesIO(buffer.getvalue())), io.BytesIO()
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as target:
        for item in source.infolist():
            fixed = zipfile.ZipInfo(item.filename, date_time=(1980, 1, 1, 0, 0, 0))
            fixed.compress_type, fixed.external_attr = zipfile.ZIP_DEFLATED, 0o600 << 16
            target.writestr(fixed, source.read(item.filename))
    return output.getvalue()


def render(report, fmt):
    if fmt not in FORMATS:
        raise ValueError('Choose CSV, PDF or DOCX')
    if report.get('schema') == PLAIN_SCHEMA:
        return {'csv': to_csv, 'pdf': to_pdf_plain, 'docx': to_docx_plain}[fmt](report)
    return {'csv': to_csv, 'pdf': to_pdf, 'docx': to_docx}[fmt](report)


def outputs(report, fmt):
    """Every file a format adds to the bundle: a CSV export of a chatbot report also
    carries its summary table as summary.csv (PDF and DOCX hold it inline)."""
    files = {FORMATS.get(fmt, ''): render(report, fmt)}
    if fmt == 'csv' and report.get('summary') is not None:
        files['summary.csv'] = summary_csv(report)
    return files
