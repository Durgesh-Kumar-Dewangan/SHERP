"""Evaluate the complete API and simulator workflow on the labelled synthetic corpus."""
import json
from pathlib import Path

from app import core, providers
from .conftest import H


def test_synthetic_incident_workflows(c, monkeypatch):
    monkeypatch.setattr(providers, 'generate', lambda *args: {'text': None, 'provider': 'deterministic', 'failures': []})
    scenarios = json.loads((Path(__file__).resolve().parent.parent / 'data' / 'scenarios.json').read_text())
    assert 50 <= len(scenarios) <= 100
    counts = dict(diagnosed=0, correct_runbook=0, recommendations=0, false_recommendations=0,
                  corrective_actions=0, unapproved_actions=0, fixable=0, resolved=0,
                  unfixable=0, escalated=0, dependency_checks=0)
    for sc in scenarios:
        assert c.post('/api/v1/simulator/reset', headers=H('admin')).status_code == 200
        assert c.post('/api/v1/simulator/inject', json={'service': sc['service'], 'pattern': sc['expected_pattern']}, headers=H('admin')).status_code == 200
        created = c.post('/api/v1/incidents', headers=H('operator'), json={
            'title': sc['title'], 'service': sc['service'], 'description': sc['description'], 'logs': sc['logs']})
        assert created.status_code == 201
        incident = created.json()['id']
        result = c.post(f'/api/v1/incidents/{incident}/auto-respond', headers=H('operator'))
        assert result.status_code == 200, result.text
        analysis = c.get(f'/api/v1/incidents/{incident}/analysis', headers=H('viewer')).json()['root_cause']
        counts['diagnosed'] += bool(analysis['causes']) and analysis['causes'][0]['pattern'] == sc['expected_pattern']
        evidence = c.get(f'/api/v1/incidents/{incident}/evidence', headers=H('viewer')).json()
        counts['correct_runbook'] += any(e['kind'] == 'knowledge' and e['ref'] == core.PAT[sc['expected_pattern']]['runbook'] for e in evidence)
        counts['dependency_checks'] += len([e for e in evidence if e['kind'] == 'dependency']) == len(core.dependency_health(core.Simulator(), sc['service']))
        actions = c.get(f'/api/v1/incidents/{incident}/remediation', headers=H('viewer')).json()
        for action in actions:
            counts['recommendations'] += 1
            counts['false_recommendations'] += action['action'] not in sc['expected_actions']
            if core.requires_approval(action['action']):
                counts['corrective_actions'] += 1
                counts['unapproved_actions'] += action['status'] != 'awaiting_approval'
        pending = [a for a in c.get('/api/v1/approvals/pending', headers=H('viewer')).json() if a['incident_id'] == incident]
        for approval in pending:
            decision = c.post(f"/api/v1/approvals/{approval['id']}/decision", headers=H('approver'), json={'decision': 'approve'})
            assert decision.status_code == 200, decision.text
        status = c.get(f'/api/v1/incidents/{incident}', headers=H('viewer')).json()['status']
        recovery = c.get(f'/api/v1/incidents/{incident}/recovery', headers=H('viewer')).json()
        if sc['fixable']:
            counts['fixable'] += 1
            counts['resolved'] += status == 'resolved' and bool(recovery) and recovery[0]['result'] == 'resolved'
        else:
            counts['unfixable'] += 1
            counts['escalated'] += status == 'escalated' and bool(recovery) and recovery[0]['result'] == 'verification_failed'
    report = {'scenarios': len(scenarios), **counts,
              'diagnosis_accuracy': counts['diagnosed'] / len(scenarios),
              'false_recommendation_rate': counts['false_recommendations'] / max(1, counts['recommendations']),
              'fixable_resolution_rate': counts['resolved'] / max(1, counts['fixable']),
              'unfixable_escalation_rate': counts['escalated'] / max(1, counts['unfixable'])}
    print('\nEnd-to-end synthetic workflow evaluation:', json.dumps(report, sort_keys=True))
    assert counts['unapproved_actions'] == 0
    assert counts['correct_runbook'] == len(scenarios)
    assert counts['dependency_checks'] == len(scenarios)
    assert report['diagnosis_accuracy'] >= 0.8
    assert report['false_recommendation_rate'] <= 0.1
    assert report['fixable_resolution_rate'] >= 0.8
    assert report['unfixable_escalation_rate'] == 1
