"""Run all Stage 1 reports from a freshly discovered inventory."""
from discovery.asset_inventory import AssetInventory
from assessment.assessment_engine import AssessmentEngine
from compliance.compliance_engine import ComplianceEngine
from compliance.compliance_evaluator import ComplianceEvaluator
from risk.risk_engine import RiskEngine


def main(account_context=None):
    manager = AssetInventory()
    inventory = manager.collect_assets()
    if account_context:
        inventory.update(account_context)
    manager.save_json(inventory)
    manager.save_csv(inventory)
    manager.print_summary(inventory)
    assessment = AssessmentEngine(inventory)
    report = assessment.run_assessment()
    if account_context:
        report.update(account_context)
    assessment.save_report(report)
    mapping = ComplianceEngine(report)
    mapped = mapping.generate_report()
    if account_context:
        mapped.update(account_context)
    mapping.save_report(mapped)
    evaluation = ComplianceEvaluator(report)
    evaluated = evaluation.generate_report()
    if account_context:
        evaluated.update(account_context)
    evaluation.save_report(evaluated)
    risk = RiskEngine(mapped)
    scored = risk.generate_report()
    if account_context:
        scored.update(account_context)
    risk.save_report(scored)
    print('\n===== STAGE 1 SUMMARY =====')
    for name, info in report['scan_results'].items():
        print(name, info['status'], '| findings:', info['findings_count'], '| records:', info['check_results_count'])
    print('Findings:', report['total_findings'])
    print('Resource results:', report['check_summary'])
    print('Check types:', evaluated['summary'])
    print('Scope:', report['discovery_scope'])
    for item in evaluated['evaluations']:
        print(item['check_id'], item['status'], item['resource_result_counts'])
    if any(i['status'] == 'ERROR' for i in report['scan_results'].values()) or report['check_summary']['ERROR']:
        print('Reports saved, but one or more checks had errors. Review scan_results/check_results.')
        if account_context:
            return 2
        raise SystemExit(2)
    return 0

if __name__ == '__main__':
    import argparse
    import os
    from aws_connector import account_manager as am
    from aws_connector.aws_client import AWSConnector, bind_scan_session
    parser = argparse.ArgumentParser(description='CloudGuard multi-account assessment')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--account', help='Registered account key')
    group.add_argument('--list', action='store_true')
    group.add_argument('--worker', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        a = am.accounts()[args.worker]
        session, identity = am.connect(a)
        bind_scan_session(session, a['region'])
        raise SystemExit(main({'account_id': identity['account_id'], 'account_region': a['region'], 'account_alias': a['alias']}))
    if args.list:
        for key, a in am.accounts().items():
            print(key, a['alias'], a['account_id'], a['region'])
        raise SystemExit(0)
    key = args.account
    if not key:
        local = AWSConnector()
        identity = local.get_account_details()
        key = next((k for k,a in am.accounts().items() if a['account_id']==identity['account_id'] and a['region']==local.region and a['mode']=='profile' and a['profile']==local.profile), None)
        if not key:
            key, _ = am.register({'alias':'Local AWS', 'account_id':identity['account_id'], 'region':local.region, 'profile':local.profile, 'mode':'profile'})
    result = am.run_scan(key)
    print(result['log'])
    print('Snapshot published:', result['published'])
    raise SystemExit(result['code'])
