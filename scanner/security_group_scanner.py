from scanner.evidence import EvidenceScanner

class SecurityGroupScanner(EvidenceScanner):
    def __init__(self, inventory):
        self.groups = inventory['security_groups']

    def scan(self):
        self.reset()
        for group in self.groups:
            for suffix, port, service in [('001',22,'SSH'),('002',3389,'RDP')]:
                def evaluate():
                    sources = []
                    for rule in group['inbound_rules']:
                        public = [x for x in ('0.0.0.0/0','::/0') if x in rule['ipv4_ranges'] + rule['ipv6_ranges']]
                        if not public:
                            continue
                        protocol = str(rule['protocol'])
                        if protocol == '-1' or (protocol in ('tcp','6') and rule['from_port'] <= port <= rule['to_port']):
                            sources.extend(public)
                    return ('FAIL' if sources else 'PASS', {'port':port,'public_sources':sorted(set(sources))})
                self.assess('CG-NET-'+suffix,group['group_id'],group['group_name'],group['region'],
                    f'Unrestricted {service} access','HIGH',f'Port {port} permits unrestricted internet sources.',
                    f'Restrict port {port} to approved sources or secure remote access.',evaluate)
        return self.findings


if __name__ == '__main__':
    from scanner.evidence import run_scanner
    run_scanner(SecurityGroupScanner)
