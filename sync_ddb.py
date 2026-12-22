import decimal
import json
import boto3

with open("data/dynamodb_store.json", "r", encoding="utf-8") as f:
    data = json.load(f, parse_float=decimal.Decimal)

ddb = boto3.resource("dynamodb", region_name="ap-south-1")

logs = data.get("logs", [])[:20]
sigs = data.get("signatures", [])[:15]
incs = data.get("incidents", [])[:15]
alerts = data.get("alerts", [])[:15]

for item in logs:
    ddb.Table("LogRecords").put_item(Item=item)
for item in sigs:
    ddb.Table("ErrorSignatures").put_item(Item=item)
for item in incs:
    ddb.Table("Incidents").put_item(Item=item)
for item in alerts:
    ddb.Table("AlertHistory").put_item(Item=item)

print(f"SYNCED OK: {len(logs)} LogRecords, {len(sigs)} ErrorSignatures, {len(incs)} Incidents, {len(alerts)} AlertHistory")
