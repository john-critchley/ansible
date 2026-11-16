#!/usr/bin/env python3
"""Ensure only IKEv2 UDP ingress. Documentation: notes infrastructure/kelp-iphone-vpn."""
import argparse
import json
import boto3
p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--region', required=True)
p.add_argument('--group-id', required=True)
p.add_argument('--profile', required=True)
p.add_argument('--account-id', required=True)
p.add_argument('--check', action='store_true')
p.add_argument('--apply', action='store_true')
a = p.parse_args()
session = boto3.Session(profile_name=a.profile, region_name=a.region)
assert session.client('sts').get_caller_identity()['Account'] == a.account_id, 'wrong AWS account'
ec2 = session.client('ec2')
group = ec2.describe_security_groups(GroupIds=[a.group_id])['SecurityGroups'][0]
def allowed(port):
    for rule in group['IpPermissions']:
        if not any(r['CidrIp'] == '0.0.0.0/0' for r in rule.get('IpRanges', [])):
            continue
        if rule['IpProtocol'] == '-1' or (rule['IpProtocol'] == 'udp' and rule['FromPort'] <= port <= rule['ToPort']):
            return True
    return False
missing = [port for port in (500, 4500) if not allowed(port)]
if missing and a.apply and not a.check:
    ec2.authorize_security_group_ingress(GroupId=a.group_id, IpPermissions=[
        {'IpProtocol': 'udp', 'FromPort': port, 'ToPort': port,
         'IpRanges': [{'CidrIp': '0.0.0.0/0', 'Description': 'Native iPhone IKEv2 VPN'}]}
        for port in missing])
print(json.dumps({'changed': bool(missing), 'missing_ports': missing, 'check': a.check}))
