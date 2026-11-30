"""Decide whether a D3 measurement can be reused or needs a new attempt."""
import argparse
import json

from capture_host import module_offset, positive_int, read_artifact
from probe import digest, selected_structure_id, valid_value


def query_probe(plan, observations, *, source, site, role, phase, field,
                capture_id=None, source_ordinal=None, current_structure=None):
    """Return only values paired with a complete occurrence and its route."""
    base = {'plan_id': plan['plan_id'], 'source_block': source, 'site': site,
            'role': role, 'phase': phase, 'field': field}
    if capture_id is not None:
        base['capture_id'] = list(capture_id)
    if source_ordinal is not None:
        base['source_ordinal'] = source_ordinal

    def decision(action, reason, **extra):
        return dict(base, action=action, reason=reason, **extra)

    if digest({k: v for k, v in plan.items() if k != 'plan_id'}) != plan['plan_id']:
        return decision('recompile', 'invalid_compiled_plan_identity')
    if current_structure is not None:
        try:
            structure_id = selected_structure_id(current_structure, plan['binary_id'])
        except ValueError:
            return decision('recompile', 'current_structure_has_no_candidate')
        if structure_id != plan['structure_id']:
            return decision('recompile', 'stale_compiled_plan')
    known_source = any(s['source_block'] == source for s in plan['sources'])
    planned_source = None if role == 'dispatcher_read' else source
    spec = next((p for p in plan['probes'] if
                 (p['site'], p['role'], p['phase'], p['source_block']) ==
                 (site, role, phase, planned_source)), None)
    if not known_source or spec is None:
        return decision('unsupported', 'measurement_absent_from_plan')
    if role == 'dispatcher_read' and field == spec['location']:
        width = spec['width']
    elif field in spec['registers']:
        width = 32 if field.startswith('w') else 64
    else:
        return decision('unsupported', 'field_absent_from_probe')

    evidence_identity = ('plan_id', 'structure_id', 'strategy', 'function')
    if observations is not None and any(observations.get(k) != plan.get(k) for k in evidence_identity):
        return decision('recollect', 'stale_observations', new_attempt_required=True)
    matches = []
    saw_incomplete = False
    for record in (observations or {}).get('records', []):
        origin = record['origin']
        ordinal = origin['source_ordinal']
        if origin['source_block'] != source or (source_ordinal is not None and ordinal != source_ordinal):
            continue
        if capture_id is not None:
            expected = '%s/%s/%s/%s/%s' % (*capture_id, source, ordinal)
            if record['id'] != expected:
                continue
        quality = record['quality']
        if not quality['complete'] or quality.get('ambiguous') or quality.get('missing'):
            saw_incomplete = True
            continue
        if role == 'state_write':
            transfer = record['transfer']
            values = [(transfer['value'], None)] if transfer['site'] == site else []
        elif role == 'decision':
            measure = record.get('decision') or {}
            values = ([(measure['values'].get(field), None)]
                      if (measure.get('site'), measure.get('phase')) == (site, phase) else [])
        else:
            values = [(row['value'], row['event_ref']) for row in record['route']['dispatch_reads']
                      if row['site'] == site]
        for value, ref in values:
            if valid_value(value) and value['width'] == width:
                matches.append({'record_id': record['id'], 'value': value, 'probe_event_ref': ref,
                                'evidence': record['evidence'],
                                'eventual_target': record['route']['eventual_target']})
    if matches:
        return decision('reuse', 'paired_value_available', matches=matches,
                        capture_source=observations.get('capture_source'))
    return decision('recollect', 'incomplete_window' if saw_incomplete else 'value_not_captured',
                    new_attempt_required=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', required=True)
    parser.add_argument('--observations')
    parser.add_argument('--structure', help='validate the compiled plan against current D2 structure')
    parser.add_argument('--source', required=True, type=module_offset)
    parser.add_argument('--site', required=True, type=module_offset)
    parser.add_argument('--role', required=True, choices=('state_write', 'decision', 'dispatcher_read'))
    parser.add_argument('--phase', default='before')
    parser.add_argument('--field', required=True)
    parser.add_argument('--run-id')
    parser.add_argument('--thread-id', type=positive_int)
    parser.add_argument('--invocation-id', type=positive_int)
    parser.add_argument('--source-ordinal', type=positive_int)
    args = parser.parse_args()
    identity = (args.run_id, args.thread_id, args.invocation_id)
    if any(v is not None for v in identity) and any(v is None for v in identity):
        parser.error('complete capture identity requires --run-id, --thread-id and --invocation-id')
    print(json.dumps(query_probe(
        read_artifact(args.plan), read_artifact(args.observations) if args.observations else None,
        source=args.source, site=args.site, role=args.role, phase=args.phase, field=args.field,
        capture_id=identity if args.run_id is not None else None, source_ordinal=args.source_ordinal,
        current_structure=read_artifact(args.structure) if args.structure else None)))


if __name__ == '__main__':
    main()
