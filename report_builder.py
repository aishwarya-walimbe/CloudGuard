"""Generate a snapshot-specific PDF locally, without external services."""
from io import BytesIO
from collections import Counter
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether, PageBreak


def build_pdf(inventory, assessment, evaluation, risk):
    out=BytesIO(); styles=getSampleStyleSheet()
    ink=colors.HexColor('#182344'); muted=colors.HexColor('#52638a')
    styles.add(ParagraphStyle(name='CGBody',fontName='Helvetica',fontSize=9,leading=13,textColor=ink,spaceAfter=5))
    styles.add(ParagraphStyle(name='CGCell',parent=styles['CGBody'],fontSize=8,leading=11,spaceAfter=0,splitLongWords=True))
    styles.add(ParagraphStyle(name='CGTitle',fontName='Helvetica-Bold',fontSize=28,leading=32,textColor=ink,spaceAfter=15))
    styles['Heading2'].textColor=ink
    def p(x,style='CGBody'): return Paragraph(escape(str(x if x is not None else 'Not available')).replace('\n','<br/>'),styles[style])
    story=[p('CLOUDGUARD / SECURITY EVIDENCE LAB'),Spacer(1,14),p('AWS security assessment','CGTitle'),p('Snapshot: '+str(assessment.get('scan_timestamp'))),p('Scope: '+str(assessment.get('discovery_scope'))),p('Internal audit evidence. Technical checks and indicative framework mappings are not a certification. Risk scores are project-defined prioritization heuristics.')]
    def heading(x): story.append(Paragraph(escape(x),styles['Heading2']))
    def grid(headers,rows,widths):
        cells=[[p(x,'CGCell') for x in headers]]+[[p(x,'CGCell') for x in r] for r in rows]
        t=Table(cells,colWidths=widths,repeatRows=1,hAlign='LEFT'); t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#e4eaff')),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#f4f7ff')]),('VALIGN',(0,0),(-1,-1),'TOP'),('LINEBELOW',(0,0),(-1,0),1,ink),('BOTTOMPADDING',(0,0),(-1,-1),6),('TOPPADDING',(0,0),(-1,-1),6)])); story.extend([t,Spacer(1,10)])
    heading('01 / Executive summary')
    rs=assessment.get('check_summary',{}); cs=evaluation.get('summary',{}); statuses=['PASS','FAIL','ERROR','NOT_EVALUATED']
    grid(['Outcome','Resource records','Check types'],[(s,rs.get(s,0),cs.get(s,0)) for s in statuses],[170,145,180]); story.append(p(f"Findings: {len(risk.get('findings',[]))}. Asset inventory: {sum(len(inventory.get(k,[])) for k in ['ec2_instances','s3_buckets','iam_users','iam_roles','security_groups'])}."))
    heading('02 / Scanner execution')
    grid(['Scanner','Status','Findings','Records','Errors'],[(k,v.get('status'),v.get('findings_count'),v.get('check_results_count'),v.get('resource_error_count', 'Unknown')) for k,v in assessment.get('scan_results',{}).items()],[130,100,85,85,95])
    heading('03 / Control coverage and mapping')
    grid(['Check / outcome','ISO 27001','NIST 800-53','CIS','Evidence coverage'],[(r.get('check_id')+' / '+r.get('status'),', '.join(r.get('frameworks',{}).get('iso27001',[])),', '.join(r.get('frameworks',{}).get('nist80053',[])),', '.join(r.get('frameworks',{}).get('cis_controls',[])),r.get('reason','')) for r in evaluation.get('evaluations',[])],[110,75,90,55,165])
    story.append(PageBreak())
    heading('04 / Prioritized findings')
    story.append(p('Detailed risk register | Ordered by project-defined risk score. Severity and risk priority are distinct.'))
    findings=sorted(risk.get('findings',[]),key=lambda r:(r.get('risk') or {}).get('risk_score',0),reverse=True)
    if not findings: story.append(p('No findings recorded in this snapshot.'))
    for i,f in enumerate(findings,1):
        r=f.get('risk') or {}; mapping=f.get('compliance') or {}
        priority=str(r.get('risk_priority') or 'UNKNOWN')
        tone=colors.HexColor({'CRITICAL':'#9f1239','HIGH':'#be314c','MEDIUM':'#a15c08','LOW':'#1765a5'}.get(priority,'#52638a'))
        title=Paragraph(f'<b>{i:02d}  |  {escape(str(f.get("check_id","")))}<br/>{escape(str(f.get("title","Security finding")))}</b>',ParagraphStyle('FindingTitle',parent=styles['CGBody'],fontSize=11,leading=15,textColor=colors.white,spaceAfter=0))
        header=Table([[title,p(f'{priority} / {r.get("risk_score","N/A")}', 'CGCell')]],colWidths=[370,125],hAlign='LEFT'); header.setStyle(TableStyle([('BACKGROUND',(0,0),(0,0),colors.HexColor('#243d8f')),('BACKGROUND',(1,0),(1,0),colors.HexColor('#f0eaff')),('VALIGN',(0,0),(-1,-1),'MIDDLE'),('LEFTPADDING',(0,0),(-1,-1),10),('TOPPADDING',(0,0),(-1,-1),9),('BOTTOMPADDING',(0,0),(-1,-1),9)]))
        labels={'iso27001':'ISO 27001','nist80053':'NIST 800-53','cis_controls':'CIS Controls'}
        def field(k,v): return [Paragraph('<b>'+escape(k)+'</b>',styles['CGCell']),p(v,'CGBody')]
        rows=[field('Resource',f.get('resource_id','Unknown')),field('Severity / region',f'{f.get("severity","Unknown")} / {f.get("region","Unknown")}'),field('Observation',f.get('description','Not provided')),field('Remediation',f.get('recommendation','Not provided')),field('Control mapping','; '.join(f'{labels.get(k,k)}: {", ".join(v)}' for k,v in mapping.items()) or 'Not mapped')]
        body=Table(rows,colWidths=[105,390],hAlign='LEFT');body.setStyle(TableStyle([('BACKGROUND',(0,0),(0,-1),colors.HexColor('#edf2ff')),('ROWBACKGROUNDS',(1,0),(1,-1),[colors.white,colors.HexColor('#f8faff')]),('VALIGN',(0,0),(-1,-1),'TOP'),('LINEBELOW',(0,0),(-1,-1),.35,colors.HexColor('#dce5fa')),('BOX',(0,0),(-1,-1),.6,colors.HexColor('#dce5fa')),('LINEBEFORE',(0,0),(0,-1),2,tone),('LEFTPADDING',(0,0),(-1,-1),10),('TOPPADDING',(0,0),(-1,-1),6),('BOTTOMPADDING',(0,0),(-1,-1),5)]))
        # A complete ordinary finding moves to the next page rather than splitting.
        story.append(KeepTogether([header,body,Spacer(1,12)]))
    heading('05 / Exceptions and limitations')
    exceptions=[r for r in assessment.get('check_results',[]) if r.get('status') in ('ERROR','NOT_EVALUATED')]
    if exceptions:
        grid(['Check','Resource','Outcome','Evidence / error'],[(r.get('check_id'),r.get('resource_id'),r.get('status'),str(r.get('error') or r.get('evidence') or 'Not provided')) for r in exceptions],[85,145,95,170])
    else: story.append(p('No resource-level errors or unevaluated records reported.'))
    story.append(p('Coverage is limited to the discovery scope and available AWS API evidence. A passed technical check does not demonstrate full control effectiveness. IAM direct administrator policy checks do not establish all effective permissions.'))
    def footer(canvas,doc):
        canvas.saveState(); canvas.setStrokeColor(muted); canvas.line(50,42,A4[0]-50,42); canvas.setFont('Helvetica',8); canvas.setFillColor(muted); canvas.drawString(50,30,'CLOUDGUARD / INTERNAL ASSESSMENT'); canvas.drawRightString(A4[0]-50,30,f'{doc.page:02d}'); canvas.restoreState()
    SimpleDocTemplate(out,pagesize=A4,leftMargin=50,rightMargin=50,topMargin=48,bottomMargin=58).build(story,onFirstPage=footer,onLaterPages=footer)
    return out.getvalue()
