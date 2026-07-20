import json

with open('data/openai_batch.jsonl') as f:
    reqs = [json.loads(x) for x in f if x.strip()]
out = []
for r in reqs:
    out.append({
        'custom_id': r['custom_id'],
        'response': {
            'status_code': 200,
            'body': {
                'data': [{'embedding': [0.1]*1536}]
            }
        }
    })

with open('data/openai_batch_out.jsonl', 'w') as f:
    f.write('\n'.join(json.dumps(x) for x in out))
