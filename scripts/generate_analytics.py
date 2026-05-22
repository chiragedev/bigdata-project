import csv
import json
import os
import re
from collections import defaultdict

def main():
    f = '/root/cybersecurity_threat_detection_logs.csv'
    out = '/root/dashboard_data'
    os.makedirs(out, exist_ok=True)
    rows = []
    
    with open(f, encoding='utf-8', errors='ignore') as fh:
        reader = csv.DictReader(fh)
        for r in reader:
            rows.append(r)
            
    print(f'Loaded {len(rows)} rows')
    
    # 1. IP Reputation (Top 10 Malicious)
    ip_stats = defaultdict(lambda: {'threat_count': 0, 'total_bytes': 0, 'distinct_targets': set()})
    for r in rows:
        if r.get('threat_label', '') in ('suspicious', 'malicious'):
            ip = r['source_ip']
            ip_stats[ip]['threat_count'] += 1
            try:
                ip_stats[ip]['total_bytes'] += int(r.get('bytes_transferred', 0) or 0)
            except ValueError:
                pass
            ip_stats[ip]['distinct_targets'].add(r.get('dest_ip', ''))
            
    top10 = sorted(ip_stats.items(), key=lambda x: -x[1]['threat_count'])[:10]
    with open(f'{out}/top_malicious_ips.json', 'w') as fh:
        for ip, d in top10:
            fh.write(json.dumps({
                'source_ip': ip,
                'threat_count': d['threat_count'],
                'total_bytes': d['total_bytes'],
                'distinct_targets': len(d['distinct_targets'])
            }) + '\n')
            
    # 2. Volume By Threat Label
    vol = defaultdict(lambda: {'total_bytes_transferred': 0, 'bytes_list': [], 'event_count': 0})
    for r in rows:
        lbl = r.get('threat_label', 'unknown')
        vol[lbl]['event_count'] += 1
        try:
            b = int(r.get('bytes_transferred', 0) or 0)
            vol[lbl]['total_bytes_transferred'] += b
            vol[lbl]['bytes_list'].append(b)
        except ValueError:
            pass
            
    with open(f'{out}/volume_by_threat.json', 'w') as fh:
        for lbl, d in vol.items():
            avg = sum(d['bytes_list']) / len(d['bytes_list']) if d['bytes_list'] else 0
            fh.write(json.dumps({
                'threat_label': lbl,
                'total_bytes_transferred': d['total_bytes_transferred'],
                'avg_bytes': avg,
                'event_count': d['event_count']
            }) + '\n')
            
    # 3. Attack Patterns (SQLi, XSS, etc.)
    sqli = re.compile(r'(?i)(union.*select|select.*from|\\x27\\s*OR\\s*|1=1|<script|/etc/passwd|\\.\\./)') 
    pat_stats = defaultdict(lambda: {'count': 0, 'label': ''})
    
    for r in rows:
        path = r.get('request_path', '')
        if path and sqli.search(path):
            key = (r.get('source_ip', ''), path)
            pat_stats[key]['count'] += 1
            pat_stats[key]['label'] = r.get('threat_label', '')
            
    top_pats = sorted(pat_stats.items(), key=lambda x: -x[1]['count'])[:50]
    with open(f'{out}/attack_patterns.json', 'w') as fh:
        for (ip, path), d in top_pats:
            fh.write(json.dumps({
                'source_ip': ip,
                'request_path': path,
                'threat_label': d['label'],
                'pattern_frequency': d['count']
            }) + '\n')
            
    print('JSON written to', out)

if __name__ == '__main__':
    main()
