import json
import os
import boto3
from datetime import datetime, timezone

ec2 = boto3.client('ec2')
s3 = boto3.client('s3')
sns = boto3.client('sns')

SNS_TOPIC_ARN = os.environ.get('SNS_TOPIC_ARN')
REPORT_BUCKET = os.environ.get('REPORT_BUCKET')

def check_security_groups():
    findings = []
    response = ec2.describe_security_groups()
    critical_ports = {
        22: 'SSH',
        3389: 'RDP',
        3306: 'MySQL',
        5432: 'PostgreSQL'
    }

    for sg in response.get('SecurityGroups', []):
        sg_id = sg['GroupId']
        sg_name = sg.get('GroupName', 'N/A')

        for perm in sg.get('IpPermissions', []):
            from_port = perm.get('FromPort')
            to_port = perm.get('ToPort')
            if from_port is None or to_port is None:
                continue

            for ip_range in perm.get('IpRanges', []):
                if ip_range.get('CidrIp') == '0.0.0.0/0':
                    for port, service in critical_ports.items():
                        if from_port <= port <= to_port:
                            findings.append({
                                'severity': 'HIGH',
                                'resource_type': 'SecurityGroup',
                                'resource_id': f"{sg_id} ({sg_name})",
                                'issue': f"Porta crítica {port} ({service}) exposta publicamente para 0.0.0.0/0"
                            })
    return findings

def check_s3_buckets():
    findings = []
    buckets = s3.list_buckets().get('Buckets', [])

    for b in buckets:
        bucket_name = b['Name']
        # 1. Verifica bloqueio de acesso público
        try:
            pab = s3.get_public_access_block(Bucket=bucket_name)
            config = pab['PublicAccessBlockConfiguration']
            if not all([
                config.get('BlockPublicAcls', False),
                config.get('IgnorePublicAcls', False),
                config.get('BlockPublicPolicy', False),
                config.get('RestrictPublicBuckets', False)
            ]):
                findings.append({
                    'severity': 'HIGH',
                    'resource_type': 'S3Bucket',
                    'resource_id': bucket_name,
                    'issue': "Public Access Block parcialmente desabilitado"
                })
        except s3.exceptions.ClientError:
            findings.append({
                'severity': 'HIGH',
                'resource_type': 'S3Bucket',
                'resource_id': bucket_name,
                'issue': "Bucket sem configuração de Public Access Block"
            })

        # 2. Verifica criptografia padrão
        try:
            s3.get_bucket_encryption(Bucket=bucket_name)
        except s3.exceptions.ClientError:
            findings.append({
                'severity': 'MEDIUM',
                'resource_type': 'S3Bucket',
                'resource_id': bucket_name,
                'issue': "Bucket sem criptografia padrão (SSE) habilitada"
            })

    return findings

def lambda_handler(event, context):
    timestamp = datetime.now(timezone.utc).isoformat()
    all_findings = check_security_groups() + check_s3_buckets()

    report = {
        'audit_timestamp_utc': timestamp,
        'total_findings': len(all_findings),
        'findings': all_findings
    }

    # Salva histórico JSON no S3
    if REPORT_BUCKET:
        file_key = f"audits/audit_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json"
        s3.put_object(
            Bucket=REPORT_BUCKET,
            Key=file_key,
            Body=json.dumps(report, indent=2, ensure_ascii=False),
            ContentType='application/json'
        )

    # Envia alerta via SNS se houver achados
    if all_findings and SNS_TOPIC_ARN:
        lines = [
            f"Relatório de Auditoria AWS ({timestamp})",
            f"Total de falhas detectadas: {len(all_findings)}\n"
        ]
        for item in all_findings:
            lines.append(f"[{item['severity']}] {item['resource_type']} - {item['resource_id']}: {item['issue']}")

        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=f"[AWS Security Alert] {len(all_findings)} falha(s) de conformidade detectada(s)",
            Message="\n".join(lines)
        )

    return {
        'statusCode': 200,
        'body': json.dumps(report, ensure_ascii=False)
    }
    