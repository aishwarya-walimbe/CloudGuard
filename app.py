"""CloudGuard / evidence workbench. Uses Stage 1 reports; no AWS writes."""
import json
import subprocess
import sys
from pathlib import Path
from collections import Counter
from html import escape
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from report_builder import build_pdf
from aws_connector import account_manager as am
from aws_connector.browser_login import browser_login
import uuid

BASE = Path(__file__).resolve().parent
DATA = None
STATUSES = ['PASS','FAIL','ERROR','NOT_EVALUATED']
COLORS = dict(zip(STATUSES,['#07966e','#df425c','#d97706','#8190aa']))
SERVICES = {'CG-NET':'Network','CG-S3':'S3','CG-IAM':'IAM','CG-EC2':'EC2','CG-LOG':'CloudTrail'}
ASSETS = {'EC2 instances':'ec2_instances','S3 buckets':'s3_buckets','IAM users':'iam_users','IAM roles':'iam_roles','Security groups':'security_groups'}
FRAMEWORKS = {'ISO 27001':'iso27001','NIST 800-53':'nist80053','CIS Controls':'cis_controls'}
NAMES = dict(zip(['CG-NET-001','CG-NET-002','CG-S3-001','CG-S3-002','CG-S3-003','CG-S3-004','CG-IAM-001','CG-IAM-002','CG-IAM-003','CG-EC2-001','CG-EC2-002','CG-EC2-003','CG-LOG-001','CG-LOG-002','CG-LOG-003'],['SSH ingress','RDP ingress','Public access block','Default encryption','Versioning','Access logging','Console MFA','Active key age','Direct admin policy','Public IPv4','Root EBS encryption','IMDSv2','Multi-region trail','Trail logging','Log integrity']))
st.set_page_config(page_title='CloudGuard / Workbench',layout='wide',initial_sidebar_state='expanded')
st.markdown('''<style>
.stApp {background:linear-gradient(135deg,#f0f7ff 0%,#faf7ff 56%,#edfaff 100%);color:#182344}
.block-container{max-width:1500px;padding-top:1.8rem;padding-bottom:3rem}
[data-testid="stHeader"]{background:rgba(246,249,255,.88)}
[data-testid="stSidebar"]{background:linear-gradient(160deg,#e5efff,#eee5ff 62%,#d9f4ff);border-right:1px solid #c9d6f4}
h1,h2,h3{letter-spacing:-.035em;color:#17254b} h1{font-size:2.4rem} h2{font-size:1.55rem}
[data-testid="stMetric"]{border:1px solid #dce5fa;border-radius:15px;padding:17px;background:linear-gradient(145deg,#fff,#f1f5ff);box-shadow:0 5px 18px #3155a00b}
[data-testid="stMetricValue"]{font-size:2rem;font-weight:750;color:#273c94}
.eyebrow{font:650 11px monospace;letter-spacing:.12em;color:#405b9c;text-transform:uppercase}
.brand-shell{display:flex;align-items:center;gap:12px;margin-top:2px}.brand{font-size:29px;font-weight:850;letter-spacing:-.06em;color:#223b96}.brand small{font:11px monospace;letter-spacing:.08em;display:block;margin-top:5px;color:#52638a}
.brand-mark{width:42px;height:42px;border-radius:14px;display:flex;align-items:center;justify-content:center;background:linear-gradient(135deg,#1e5ee8,#6940db 55%,#19c6ff);box-shadow:0 10px 20px rgba(68,92,177,.18)}
.brand-mark svg{width:27px;height:27px}
.hero{background:linear-gradient(120deg,#1b56d8 0%,#4d4edd 42%,#7a3fe0 78%,#18bfff 110%);color:white;border-radius:24px;padding:30px 32px;margin:8px 0 22px;box-shadow:0 18px 36px rgba(47,79,197,.20);overflow:hidden;position:relative}
.hero:before{content:'';position:absolute;inset:auto -40px -55px auto;width:240px;height:240px;background:radial-gradient(circle at center,rgba(255,255,255,.20),rgba(255,255,255,0) 68%)}
.hero-grid{display:flex;align-items:center;justify-content:space-between;gap:22px;position:relative;z-index:1}.hero-copy{max-width:760px}.hero h1{color:white!important;margin:8px 0 10px;font-size:2.5rem;line-height:1.05}.hero p{color:#eef2ff;margin:0;font-size:15px;max-width:700px}.hero small{letter-spacing:.16em;font-weight:700;color:#dbeafe}.hero-badges{display:flex;gap:10px;flex-wrap:wrap;margin-top:18px}.hero-badges span{padding:7px 12px;border-radius:999px;background:rgba(255,255,255,.16);backdrop-filter:blur(6px);font-size:12px;font-weight:650;color:#f8fbff;border:1px solid rgba(255,255,255,.15)}
.hero-mark{min-width:104px;width:104px;height:104px;border-radius:28px;background:rgba(255,255,255,.14);display:flex;align-items:center;justify-content:center;border:1px solid rgba(255,255,255,.16);box-shadow:inset 0 1px 0 rgba(255,255,255,.18)}
.hero-mark svg{width:72px;height:72px}
.welcome-note{background:linear-gradient(120deg,rgba(255,255,255,.78),rgba(255,255,255,.62));border:1px solid #d8e3fd;border-radius:14px;padding:14px 16px;margin:8px 0 20px;color:#31466c}
[data-testid="stSidebar"] [role="radiogroup"] label{padding:9px 8px;border-radius:9px;margin:2px 0;min-height:39px}
[data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked){background:linear-gradient(100deg,#c8dcff,#d9caff);border:1px solid #aebdf1}
.stButton button,.stDownloadButton button{border-radius:9px;font-weight:650;min-height:42px}
.stButton button[kind="primary"],.stDownloadButton button[kind="primary"]{background:linear-gradient(110deg,#2563eb,#7042dd);color:white;border:0}
[data-testid="stDataFrame"]{border:1px solid #dce5fa;border-radius:10px;overflow:hidden}
[data-testid="stExpander"]{background:#ffffffbd;border-radius:10px}
</style>''',unsafe_allow_html=True)

def read(name):
    if DATA is None: return {}
    try: return json.loads((DATA/name).read_text(encoding='utf-8'))
    except FileNotFoundError: return {}
    except (OSError,ValueError) as e: st.error(f'Cannot read {name}: {e}'); return {}

def service(r): return SERVICES.get(str(r.get('check_id','')).rsplit('-',1)[0],'Other')
def score(r): return float((r.get('risk') or {}).get('risk_score') or 0)
def label(r): return str(r.get('resource_name') or r.get('resource_id') or 'Unknown')
def count(rows): return Counter(r.get('status','NOT_EVALUATED') for r in rows)
def pct(n,d): return f'{100*n/d:.1f}%' if d else '—'
def table(rows):
    if len(rows): st.dataframe(pd.DataFrame(rows),hide_index=True,use_container_width=True)
    else: st.info('No matching records.')
def csv(rows):
    # Neutralize spreadsheet formula prefixes in text exports.
    df=pd.DataFrame(rows)
    for col in df.columns:
        df[col]=df[col].map(lambda x: "'"+x if isinstance(x,str) and x.lstrip().startswith(('=','+','-','@')) else x)
    return df.to_csv(index=False).encode('utf-8-sig')
def chart(fig):
    fig.update_layout(paper_bgcolor='rgba(255,255,255,0)',plot_bgcolor='rgba(255,255,255,0)',font_color='#25365d',margin=dict(l=10,r=10,t=15,b=15),legend_title_text='')
    st.plotly_chart(fig,use_container_width=True,config={'displaylogo':False})
def inspect(rows,key):
    if not rows: st.info('No matching evidence.'); return
    i=st.selectbox('Inspect evidence record',range(len(rows)),format_func=lambda i:f"{rows[i].get('check_id')} / {label(rows[i])} / {rows[i].get('status')}",key=key)
    r=rows[i]; st.write(f"**{NAMES.get(r.get('check_id'),r.get('check_id'))} — {r.get('status')}**")
    st.caption(str(r.get('resource_id',''))); st.json(r,expanded=True)
def filter_records(rows,key):
    a,b,c=st.columns([1,1,2]); sv=a.multiselect('Service',list(SERVICES.values())+['Other'],default=list(SERVICES.values())+['Other'],key=key+'s'); ss=b.multiselect('Outcome',STATUSES,default=STATUSES,key=key+'t'); q=c.text_input('Search evidence',key=key+'q').casefold()
    return [r for r in rows if service(r) in sv and r.get('status') in ss and q in json.dumps(r,default=str).casefold()]
def evidence_rows(rows): return [{'Check':r.get('check_id'),'Test':NAMES.get(r.get('check_id'),''),'Resource':label(r),'Outcome':r.get('status'),'Region':r.get('region'),'Error':r.get('error','')} for r in rows]
def finding_rows(rows): return [{'Check':r.get('check_id'),'Resource':label(r),'Issue':r.get('title'),'Severity':r.get('severity'),'Risk':score(r),'Priority':(r.get('risk') or {}).get('risk_priority'),'Remediation':r.get('recommendation')} for r in rows]

# Apply navigation changes before creating the associated widgets.
pending = st.session_state.pop('pending_navigation', None)
if pending:
    st.session_state['selected_account'], st.session_state['workspace'] = pending
notice = st.session_state.pop('onboarding_result', None)
with st.sidebar:
    st.markdown('''<div class="brand-shell"><div class="brand-mark"><svg viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M21 47h22a11 11 0 0 0 1.2-21.93A15.5 15.5 0 0 0 15.8 27.6 9.5 9.5 0 0 0 21 47Z" fill="white" fill-opacity="0.92"/><path d="M32 22 23.5 26v8.2c0 6.1 4.2 11.7 8.5 13.8 4.3-2.1 8.5-7.7 8.5-13.8V26L32 22Z" fill="#3159DA"/><path d="M32 27.5v15.2" stroke="white" stroke-width="2.6" stroke-linecap="round"/><path d="M27.8 33.6h8.4" stroke="white" stroke-width="2.6" stroke-linecap="round"/></svg></div><div class="brand">cloudguard<small>SECURITY / EVIDENCE LAB</small></div></div>''',unsafe_allow_html=True)
    st.divider()
    try:
        registry = am.accounts()
    except Exception as exc:
        st.error(f'Account registry unavailable: {exc}')
        st.stop()
    if st.session_state.get('selected_account') not in registry:
        st.session_state['selected_account'] = next(iter(registry), None)
    selected_key = st.selectbox('Active AWS account', [None]+list(registry), format_func=lambda k: f"{registry[k]['alias']} · {registry[k]['account_id'][-4:]} · {registry[k]['region']}" if k else 'Select an account', key='selected_account')
    page=st.radio('WORKSPACE',['01  Posture','02  Asset register','03  Evidence explorer','04  Control mapping','05  Risk register','06  Assessment centre','07  Report centre','08  AI analyst','09  Account manager'], index=0 if registry else 8,key='workspace')
    st.divider(); st.caption('AWS audit\n')
active = registry.get(selected_key)
if active:
    try: DATA = am.latest(selected_key)
    except Exception as exc: st.error(f'Snapshot unavailable: {exc}')
inv=read('asset_inventory.json'); assessment=read('security_findings.json'); evaluation=read('compliance_evaluation.json'); risk=read('risk_findings.json')
records=assessment.get('check_results',[]); checks=evaluation.get('evaluations',[]); ts=assessment.get('scan_timestamp')
synced=bool(ts and evaluation.get('scan_timestamp')==ts and risk.get('scan_timestamp')==ts and inv.get('scan_timestamp')==assessment.get('inventory_timestamp'))
findings=risk.get('findings',[]) if synced else assessment.get('findings',[])
if not synced: checks=[]
rc=count(records); cc=count(checks)
descriptions=['Understand your cloud exposure and security control outcomes.','Explore discovered resources and their assessment evidence.','Investigate passing checks, violations and execution exceptions.','Trace AWS checks to ISO, NIST and CIS controls.','Prioritize findings and review actionable remediation.','Connect to AWS and run a fresh read-only assessment.','Export a structured audit report and supporting evidence.','Evidence-grounded analysis workspace — planned integration.','Connect authorized AWS accounts and compare assessment snapshots.']

def render_hero(title, description, posture=False):
    badges = [' AWS audit','Evidence-backed checks','Risk-ranked findings'] if posture else ['Interactive workspace','Live assessment data','Export-ready reporting']
    badge_html = ''.join(f'<span>{escape(b)}</span>' for b in badges)
    st.markdown(f'''<div class="hero"><div class="hero-grid"><div class="hero-copy"><small>CLOUDGUARD / SECURITY INTELLIGENCE</small><h1>{escape(title)}</h1><p>{escape(description)}</p><div class="hero-badges">{badge_html}</div></div><div class="hero-mark"><svg viewBox="0 0 72 72" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M23 54h25.5a12.5 12.5 0 0 0 1.2-24.94A17.5 17.5 0 0 0 17.8 31.5 10.8 10.8 0 0 0 23 54Z" fill="white" fill-opacity="0.97"/><path d="M36 24 26 28.6v9.7c0 7.1 5 13.6 10 16 5-2.4 10-8.9 10-16v-9.7L36 24Z" fill="#3A5BDB"/><path d="M36 31v17" stroke="white" stroke-width="3" stroke-linecap="round"/><path d="M31.1 37.5h9.8" stroke="white" stroke-width="3" stroke-linecap="round"/></svg></div></div></div>''',unsafe_allow_html=True)
st.markdown(f'<div class="hero"><small>CLOUDGUARD / SECURITY INTELLIGENCE</small><h1>{escape(page[4:].title())}</h1><p>{escape(descriptions[int(page[:2])-1])}</p></div>',unsafe_allow_html=True)
if not page.startswith('09') and not active:
    st.info('Connect and select an account in Account manager before opening the assessment workspaces.')
    st.stop()
if notice:
    if notice['published'] and notice['code']==0:
        st.success('Account connected and assessment loaded.')
    elif notice['published']:
        st.warning('Account connected; assessment loaded with check errors. Review Assessment centre.')
    else:
        st.error('Account registered, but assessment failed. No new snapshot was published. See details below.')
        st.code(notice['log'])
if not page.startswith('09') and not synced:
    st.warning('No synchronized snapshot for this account. Run a fresh assessment in Assessment centre.')
    if not page.startswith('06'):
        st.stop()
if page.startswith('01'):
    a,b,c,d=st.columns(4); a.metric('Discovered assets',sum(len(inv.get(k,[])) for k in ASSETS.values())); b.metric('Findings',len(findings) if assessment else '—'); c.metric('Check-type pass rate',pct(cc['PASS'],len(checks))); d.metric('Resource pass rate',pct(rc['PASS'],len(records)))
    st.markdown('<div class="welcome-note"><strong>Welcome to CloudGuard.</strong> This landing view summarizes your assessment in one glance — control outcomes, finding concentration and service-level exposure. Use the sidebar to move into detailed evidence, risk and reporting workflows.</div>',unsafe_allow_html=True)
    left,right=st.columns([1.35,1])
    with left:
        st.markdown('### Overall findings graph')
        finding_service=[]
        sev_order=['CRITICAL','HIGH','MEDIUM','LOW']
        for s in SERVICES.values():
            bucket=[f for f in findings if service(f)==s]
            sev=Counter(f.get('severity','LOW') for f in bucket)
            for level in sev_order:
                finding_service.append({'Service':s,'Severity':level,'Findings':sev.get(level,0)})
        if findings:
            fig=px.bar(pd.DataFrame(finding_service),x='Service',y='Findings',color='Severity',barmode='stack',color_discrete_map={'CRITICAL':'#8f1239','HIGH':'#df425c','MEDIUM':'#f59e0b','LOW':'#4f8ef7'})
            fig.update_layout(height=340)
            chart(fig)
        else:
            st.info('No findings recorded in the current snapshot.')
    with right:
        st.markdown('### Overall check outcomes')
        if checks:
            outcome_df=pd.DataFrame([{'Outcome':k.replace('NOT_EVALUATED','N/E'),'Checks':v} for k,v in cc.items()])
            chart(px.pie(outcome_df,names='Outcome',values='Checks',hole=.58,color='Outcome',color_discrete_map={'PASS':'#07966e','FAIL':'#df425c','ERROR':'#d97706','N/E':'#8190aa'}).update_layout(height=340))
        else: st.info('No check outcomes yet.')
    left,right=st.columns(2)
    with left:
        st.markdown('### Results by service')
        df=pd.DataFrame([{'Service':s,'Outcome':t,'Checks':count([r for r in records if service(r)==s])[t]} for s in SERVICES.values() for t in STATUSES])
        chart(px.bar(df,x='Checks',y='Service',color='Outcome',orientation='h',color_discrete_map=COLORS,category_orders={'Outcome':STATUSES}).update_layout(height=300,barmode='stack'))
    with right:
        st.markdown('### Finding severity')
        severity=Counter(f.get('severity','UNKNOWN') for f in findings)
        if severity:
            chart(px.bar(pd.DataFrame([{'Severity':k,'Findings':v} for k,v in severity.items()]),x='Severity',y='Findings',color='Severity',color_discrete_map={'CRITICAL':'#9f1239','HIGH':'#df425c','MEDIUM':'#f59e0b','LOW':'#4488de'}).update_layout(height=300,showlegend=False))
        else: st.info('No recorded findings.')
    st.markdown('### Control surface'); st.caption('Use the selector below to drill into a check. Colors encode verified check-type outcomes, not framework certification.')
    if checks:
        lookup={r['check_id']:r for r in checks}; ids=list(NAMES); z=[]; txt=[]; custom=[]
        for s in SERVICES.values():
            zr=[]; tr=[]; cr=[]
            for cid in ids:
                r=lookup.get(cid,{}) if service({'check_id':cid})==s else {}; status=r.get('status'); zr.append(STATUSES.index(status) if status in STATUSES else None); tr.append(status.replace('NOT_EVALUATED','N/E') if status else ''); cr.append(NAMES[cid])
            z.append(zr); txt.append(tr); custom.append(cr)
        scale=[]
        for i,s in enumerate(STATUSES): scale.extend([[i/4,COLORS[s]],[(i+1)/4,COLORS[s]]])
        fig=go.Figure(go.Heatmap(z=z,x=ids,y=list(SERVICES.values()),text=txt,texttemplate='%{text}',textfont={'color':'white','size':10},customdata=custom,hovertemplate='%{x}: %{customdata}<br>%{text}<extra></extra>',zmin=-.5,zmax=3.5,colorscale=scale,showscale=False,xgap=3,ygap=3)); fig.update_layout(height=310); chart(fig)
        cid=st.selectbox('Drill into check',list(lookup),format_func=lambda x:f'{x} — {NAMES.get(x,x)}'); st.write(lookup[cid]['reason']); inspect([r for r in records if r.get('check_id')==cid],'overview_inspect')
    st.markdown('### Service ledger'); table([{'Service':s,**{t:count([r for r in records if service(r)==s])[t] for t in STATUSES}} for s in SERVICES.values()])
    if findings:
        st.markdown('### Highest-priority remediation'); table(finding_rows(sorted(findings,key=score,reverse=True)[:5]))
elif page.startswith('02'):
    cat=st.selectbox('Asset class',list(ASSETS)); q=st.text_input('Search asset register').casefold(); items=[r for r in inv.get(ASSETS[cat],[]) if q in json.dumps(r).casefold()]; table(items); st.download_button('Export selected assets',csv(items),'assets.csv','text/csv')
    if items:
        i=st.selectbox('Inspect asset',range(len(items)),format_func=lambda i:str(items[i].get('name') or items[i].get('username') or items[i].get('bucket_name') or items[i].get('group_name') or items[i].get('role_name') or i)); asset=items[i]; st.json(asset); ids={asset.get(k) for k in ['instance_id','arn','bucket_name','group_id'] if asset.get(k)}; inspect([r for r in records if r.get('resource_id') in ids],'asset_evidence')
elif page.startswith('03'):
    rows=filter_records(records,'e'); st.caption(f'{len(rows)} matching evidence records'); table(evidence_rows(rows)); st.download_button('Export evidence CSV',csv(evidence_rows(rows)),'evidence.csv','text/csv'); inspect(rows,'evidence_detail')
    st.markdown('### Findings linked to selection'); pairs={(r.get('check_id'),r.get('resource_id')) for r in rows}; table(finding_rows([f for f in findings if (f.get('check_id'),f.get('resource_id')) in pairs]))
elif page.startswith('04'):
    fw=st.selectbox('Framework',list(FRAMEWORKS)); key=FRAMEWORKS[fw]; status=st.multiselect('Check outcome',STATUSES,default=STATUSES); rows=[r for r in checks if r.get('status') in status]; st.info('Mappings indicate technical control relevance; they do not certify ISO, NIST or CIS compliance.')
    tab=[{'Check':r['check_id'],'Test':NAMES.get(r['check_id']),'Outcome':r['status'],'Mapped controls':', '.join(r.get('frameworks',{}).get(key,[])),'Coverage attested':r.get('coverage_complete',False),'Reason':r.get('reason')} for r in rows]; table(tab); st.download_button('Export mapping',csv(tab),'control_mapping.csv','text/csv')
    if rows:
        cid=st.selectbox('Trace control evidence',[r['check_id'] for r in rows]); inspect([r for r in records if r.get('check_id')==cid],'control_evidence')
elif page.startswith('05'):
    st.caption('Risk scores are project-defined prioritization heuristics, not CVSS or measured likelihood × impact.'); levels=['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN']; selected=st.multiselect('Risk priority',levels,default=levels); minscore=st.slider('Minimum risk score',0,100,0); rows=[r for r in findings if synced and (r.get('risk') or {}).get('risk_priority','UNKNOWN') in selected and score(r)>=minscore]; rows.sort(key=score,reverse=True)
    if rows:
        df=pd.DataFrame([{'Issue':f"{r.get('check_id')} / {label(r)}",'Score':score(r),'Priority':(r.get('risk') or {}).get('risk_priority')} for r in rows[:12]]); chart(px.bar(df,x='Score',y='Issue',color='Priority',orientation='h',color_discrete_map={'CRITICAL':'#792c31','HIGH':'#b64439','MEDIUM':'#b57819','LOW':'#197968'}).update_yaxes(autorange='reversed')); table(finding_rows(rows)); i=st.selectbox('Inspect remediation',range(len(rows)),format_func=lambda i:f"{rows[i].get('check_id')} / {label(rows[i])}"); st.json(rows[i]); st.download_button('Export risk register',csv(finding_rows(rows)),'risk_register.csv','text/csv')
    else: st.info('No synchronized risk findings match.')
elif page.startswith('06'):
    st.markdown('### Assessment operations'); st.write('Runs the existing Stage 1 pipeline in the current Python environment. No AWS resources are modified. AWS API permissions and credentials must be configured locally.')
    if active['mode'] == 'role':
        st.caption('External account: renew your source AWS sign-in only if needed. CloudGuard obtains fresh target role credentials automatically for each assessment.')
    if st.button('Renew source AWS sign-in in browser' if active['mode'] == 'role' else 'Reconnect AWS in browser'):
        try:
            with st.spinner('Complete sign-in in the AWS browser window…'):
                browser_login(active['profile'], active['region'])
                _, identity = am.connect(active)
            st.success('Reconnected to the registered AWS account.')
        except Exception as exc:
            st.error(f'Reconnection failed: {exc}')
    if st.button('Verify AWS identity'):
        try:
            _, identity=am.connect(active); st.success('AWS identity verified'); st.write(identity)
        except Exception as e: st.error(str(e))
    if st.button('Run fresh assessment',type='primary'):
        with st.spinner('Discovering assets and evaluating security checks…'):
            try:
                st.session_state['last_run_'+selected_key]=am.run_scan(selected_key); st.rerun()
            except Exception as e: st.error(str(e))
    if 'last_run_'+selected_key in st.session_state:
        result=st.session_state['last_run_'+selected_key]; (st.success if result['code']==0 else st.warning)(f"Pipeline exit code: {result['code']} | Snapshot published: {result['published']}"); st.code(result['log'])
    st.markdown('### Assessment history')
    table(am.history(selected_key))
    table([{'Scanner':k,'Status':v.get('status'),'Findings':v.get('findings_count'),'Records':v.get('check_results_count'),'Resource errors':v.get('resource_error_count')} for k,v in assessment.get('scan_results',{}).items()])
elif page.startswith('07'):
    st.write('Export the current assessment snapshot. Reports contain internal AWS resource identifiers; share only with authorized recipients.')
    if synced:
        if st.button('Prepare assessment PDF',type='primary'):
            try: st.session_state['pdf']=(selected_key,ts,build_pdf(inv,{**assessment,'discovery_scope':f"Account {active['account_id']} / {active['region']} | {assessment.get('discovery_scope','')}"},evaluation,risk))
            except Exception as e: st.error(f'PDF generation failed: {e}')
        prepared=st.session_state.get('pdf')
        if prepared and prepared[:2]==(selected_key,ts): st.download_button('Download assessment PDF',prepared[2],f"CloudGuard_{active['account_id']}_{active['region']}.pdf",'application/pdf')
        st.download_button('Download risk register CSV',csv(finding_rows(findings)),'risk_register.csv','text/csv')
    else: st.info('Run a fresh assessment before generating a consolidated report.')
    st.download_button('Download evidence CSV',csv(evidence_rows(records)),'evidence.csv','text/csv')
elif page.startswith('08'):
    st.markdown('### Analyst workspace'); st.info('Stage 3 is not connected yet. No AI calls or automated remediation are enabled.'); st.write('Use Evidence explorer to inspect deterministic findings and the Risk register to review remediation.')

elif page.startswith('09'):
    st.markdown('### Connect an AWS account')
    mode = st.radio('Account type', ['My AWS account', 'External AWS account'], horizontal=True)
    external = mode == 'External AWS account'
    try:
        profiles, regions = am.available_profiles(), am.available_regions()
    except Exception as exc:
        st.error(f'Cannot discover AWS configuration: {exc}')
        profiles, regions = [], []
    alias = st.text_input('Account name', placeholder='e.g. Client A' if external else 'e.g. Personal AWS')
    region = st.selectbox('Scan region', regions, index=regions.index('ap-south-1') if 'ap-south-1' in regions else 0)
    role = ''
    external_id = ''
    if external:
        role = st.text_input('Target IAM role ARN', placeholder='arn:aws:iam::123456789012:role/CloudGuardAuditRole').strip()
        if st.session_state.pop('rotate_external_id', False) or 'external_id_value' not in st.session_state:
            st.session_state['external_id_value'] = str(uuid.uuid4())
        external_id = st.text_input('External ID', key='external_id_value', help='Must match the value in the target role trust policy. Use the generated value for a new setup, or enter the existing authorized value.').strip()
    # Remember the selected source profile across account onboarding in this session.
    choices = profiles + ['Create a new profile…']
    preferred = st.session_state.get('preferred_source_profile')
    if preferred not in profiles:
        preferred = active.get('profile') if active else None
    if preferred not in profiles:
        preferred = profiles[0] if profiles else choices[-1]
    with st.expander('Source sign-in settings' if external else 'AWS sign-in settings', expanded=not external or not profiles):
        profile_choice = st.selectbox('Your AWS sign-in profile', choices, index=choices.index(preferred), key='login_source_choice')
        profile = st.text_input('New profile name', placeholder='e.g. audit-source').strip() if profile_choice == choices[-1] else profile_choice
        new_conflict = profile_choice == choices[-1] and profile in profiles
        if new_conflict:
            st.warning('Select the existing profile instead.')
        if st.button('Sign in / reconnect with AWS', disabled=not (profile and region) or new_conflict):
            st.session_state.pop('source_identity', None)
            try:
                with st.spinner('Complete sign-in in the official AWS browser window…'):
                    browser_login(profile, region)
                    identity = am.discover_identity(profile, region)
                st.session_state['preferred_source_profile'] = profile
                st.session_state['source_identity'] = (profile, region, identity)
                st.success('Source AWS sign-in verified.')
            except Exception as exc:
                st.error(f'Sign-in failed: {exc}')
        if st.button('Check source identity', disabled=not (profile and region) or new_conflict):
            st.session_state.pop('source_identity', None)
            try:
                identity = am.discover_identity(profile, region)
                st.session_state['source_identity'] = (profile, region, identity)
                st.session_state['preferred_source_profile'] = profile
                st.success('Source identity verified.')
            except Exception as exc:
                st.error(f'Source verification failed: {exc}')
        source = st.session_state.get('source_identity')
        if source and source[:2] == (profile, region):
            st.code(source[2]['arn'])
        st.caption('AWS handles passwords and MFA. No permanent keys are entered in CloudGuard.')
    if external:
        st.caption(f'Authorization source: {profile or "Not selected"}. Change or renew it under Source sign-in settings.')
        with st.expander('First-time setup — IAM authorization policies'):
            st.write('The external account administrator must authorize your source IAM principal once. Use the same External ID as above. The source administrator must allow AssumeRole on the exact target role.')
            source = st.session_state.get('source_identity')
            import re
            exact = r'arn:aws:iam::[0-9]{12}:(?:user|role)/[A-Za-z0-9+=,.@_/-]+'
            observed = source[2]['arn'] if source and source[:2] == (profile, region) else ''
            suggested = observed if re.fullmatch(exact, observed) else ''
            principal = st.text_input('Exact source IAM user or role ARN', value=suggested, help='For an STS assumed-role session, obtain the exact underlying IAM role ARN including its path from the source administrator.').strip()
            if observed:
                st.caption('Verified source: ' + observed)
            if principal and re.fullmatch(exact, principal) and re.fullmatch(r'[A-Za-z0-9+=,.@:/_-]{2,1224}', external_id):
                trust = am.read_json(BASE/'config'/'trust_policy_template.json')
                trust['Statement'][0]['Principal']['AWS'] = principal
                trust['Statement'][0]['Condition']['StringEquals']['sts:ExternalId'] = external_id
                st.download_button('Download target trust policy', json.dumps(trust,indent=2), 'trust_policy.json', 'application/json')
            st.download_button('Download target audit permissions', (BASE/'config'/'audit_role_policy.json').read_bytes(), 'audit_role_policy.json', 'application/json')
            if role:
                try:
                    am.target_account_id(role)
                    source_policy = am.read_json(BASE/'config'/'source_assume_role_policy_template.json')
                    source_policy['Statement'][0]['Resource'] = role
                    st.download_button('Download source AssumeRole permissions', json.dumps(source_policy,indent=2), 'source_assume_role_policy.json', 'application/json')
                except ValueError as exc:
                    st.warning(str(exc))
    config = {'alias':alias.strip(), 'profile':profile or '', 'region':region or '', 'mode':'role' if external else 'profile', 'role_arn':role, 'external_id':external_id}
    if st.button('Connect and assess account', type='primary', disabled=not (alias.strip() and profile and region and (not external or (role and external_id))) or new_conflict):
        st.session_state.pop('connection_preview', None)
        status = st.empty()
        try:
            key, identity, result = am.connect_and_assess(config, progress=lambda message: status.info(message))
            st.session_state['preferred_source_profile'] = profile
            st.session_state['last_run_'+key] = result
            st.session_state['onboarding_result'] = result
            st.session_state['pending_navigation'] = (key, '01  Posture' if result['published'] else '06  Assessment centre')
            if external and result['published']:
                st.session_state['rotate_external_id'] = True
            st.rerun()
        except Exception as exc:
            status.empty()
            st.error(f'Connection failed: {exc}')
            st.caption('For expired sessions, renew AWS sign-in in settings. For target AssumeRole AccessDenied, verify the source permission, target trust and External ID.')
    st.caption('On-demand assessments and saved snapshots. No scheduled polling is enabled.')
    st.markdown('### Account comparison')
    comparison=[]
    for key,a in registry.items():
        row={'Account':a['alias'],'Account ID':a['account_id'],'Region':a['region'],'Snapshot':None,'Findings':None,'PASS':None,'FAIL':None,'ERROR':None,'NOT_EVALUATED':None}
        try:
            folder=am.latest(key)
            if folder:
                report=am.read_json(folder/'security_findings.json'); ev=am.read_json(folder/'compliance_evaluation.json')
                row.update({'Snapshot':report['scan_timestamp'],'Findings':report['total_findings'],**ev['summary']})
        except Exception as exc: st.warning(f"{a['alias']}: {exc}")
        comparison.append(row)
    if comparison: table(comparison)
    else: st.info('No accounts registered yet. Connect and assess an account above.')
    scanned=[r for r in comparison if r['Snapshot']]
    if scanned:
        df=pd.DataFrame(scanned); df['Account scope']=df['Account']+' / '+df['Account ID'].str[-4:]+' / '+df['Region']
        chart(px.bar(df,x='Account scope',y='Findings',color='Account scope').update_layout(showlegend=False))
        long=df.melt(id_vars=['Account scope'],value_vars=STATUSES,var_name='Outcome',value_name='Check types')
        chart(px.bar(long,x='Account scope',y='Check types',color='Outcome',barmode='stack',color_discrete_map=COLORS))
    st.caption('Comparison uses each account’s latest snapshot, not necessarily the same assessment time. IAM/S3 overlap across regional scopes; totals are not deduplicated.')
    if registry:
        if st.button('Scan all registered accounts',type='primary'):
            results=[]
            for key,a in registry.items():
                with st.spinner(f"Scanning {a['alias']}..."):
                    try:
                        result=am.run_scan(key); results.append({'Account':a['alias'],'Exit code':result['code'],'Published':result['published']})
                    except Exception as exc: results.append({'Account':a['alias'],'Error':str(exc)})
            st.session_state['batch_results']=results; st.rerun()
        if 'batch_results' in st.session_state: table(st.session_state['batch_results'])
        st.markdown('### Disconnect an account')
        target=st.selectbox('Registration to remove',list(registry),format_func=lambda k:registry[k]['alias']+' / '+registry[k]['region'])
        confirm=st.checkbox('Remove this registration from CloudGuard (retain reports on local disk)')
        if st.button('Disconnect',disabled=not confirm):
            am.disconnect(target); st.rerun()
        st.caption('Disconnecting locally does not revoke AWS role trust. The account administrator must revoke access in AWS if required.')
