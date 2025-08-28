import csv
import json
import re

# Regular expressions for PII (Standalone)
PHONE_PATTERN = re.compile(r'^\\d{10}$')
AADHAR_PATTERN = re.compile(r'^\\d{12}$')
PASSPORT_PATTERN = re.compile(r'^[A-Z][0-9]{7}$')
UPI_PATTERN = re.compile(r'^[\\w.+-]+@[\\w.-]+$')
EMAIL_PATTERN = re.compile(r'^[\\w.+-]+@[\\w.-]+$')
IP_PATTERN = re.compile(r'^(?:[0-9]{1,3}\\.){3}[0-9]{1,3}$')

def redact_phone(val):
    return val[:2] + 'XXXXXX' + val[-2:]

def redact_aadhar(val):
    return val[:4] + 'XXXXXX' + val[-2:]

def redact_passport(val):
    return "[REDACTED_PII]"

def redact_upi(val):
    user, dom = val.split('@')
    return user[:2] + 'XXX@' + dom

def redact_email(val):
    user, dom = val.split('@')
    return user[:2] + 'XXX@' + dom[:2] + 'XXX.com'

def redact_name(val):
    parts = val.split(' ')
    return ' '.join([p[0] + 'XXX' for p in parts])

def is_full_name(val):
    return ' ' in val and len(val.split()) >= 2

def is_address(val):
    return ',' in val and len(val) > 10

def detect_and_redact(obj):
    # Standalone PII
    pii = []
    redact = dict()
    combinatorial = dict()
    for k, v in obj.items():
        if k == 'phone' and PHONE_PATTERN.match(str(v)):
            redact[k] = redact_phone(str(v))
            pii.append(k)
        elif k == 'aadhar' and AADHAR_PATTERN.match(str(v)):
            redact[k] = redact_aadhar(str(v))
            pii.append(k)
        elif k == 'passport' and PASSPORT_PATTERN.match(str(v)):
            redact[k] = redact_passport(str(v))
            pii.append(k)
        elif k == 'upi_id' and UPI_PATTERN.match(str(v)):
            redact[k] = redact_upi(str(v))
            pii.append(k)
        elif k == 'name' and is_full_name(str(v)):
            combinatorial['name'] = str(v)
        elif k == 'email' and EMAIL_PATTERN.match(str(v)):
            combinatorial['email'] = str(v)
        elif k == 'address' and is_address(str(v)):
            combinatorial['address'] = str(v)
        elif k == 'ip_address' and IP_PATTERN.match(str(v)):
            combinatorial['ip_address'] = str(v)
        else:
            redact[k] = v
    # Combinatorial detection
    if len(combinatorial) >= 2:
        for k, v in combinatorial.items():
            if k == 'name':
                redact[k] = redact_name(v)
            elif k == 'email':
                redact[k] = redact_email(v)
            elif k == 'address' or k == 'ip_address':
                redact[k] = '[REDACTED_PII]'
            pii.append(k)
    else:
        for k, v in combinatorial.items():
            redact[k] = v
    is_pii = bool(pii)
    return redact, is_pii

with open('iscp_pii_dataset_-_Sheet1.csv', encoding='utf-8') as infile, \
        open('redacted_output_candidate_full_name.csv', 'w', encoding='utf-8', newline='') as outfile:
    reader = csv.DictReader(infile)
    writer = csv.DictWriter(outfile, fieldnames=['record_id', 'redacted_data_json', 'is_pii'])
    writer.writeheader()
    for row in reader:
        # Some CSV rows may have escape issues, so sanitize input
        try:
            data_json = json.loads(row['data_json'].replace("''", '"').replace("'", '"'))
        except Exception:
            continue
        redacted, is_pii = detect_and_redact(data_json)
        writer.writerow({
            'record_id': row['record_id'],
            'redacted_data_json': json.dumps(redacted, ensure_ascii=False),
            'is_pii': str(is_pii)
        })
print('Output written to redacted_output_candidate_full_name.csv')
