#!/usr/bin/env node
import { TraceError } from '../capture/layout.mjs';
import { ingestFiles } from '../casebook/intake.mjs';
import { auditCase, inspectTicket } from '../casebook/report.mjs';
import { auditPin, pinCase } from '../casebook/pins.mjs';
import { inspectRecords } from '../casebook/records.mjs';
import { exportCapsule, sealCase, verifyFile } from '../capsule/dispatch.mjs';
import { compareFiles } from '../capsule/compare.mjs';
import { readBounded } from '../casebook/objects.mjs';
import { MAX_PLAN_BYTES } from '../casebook/archive-codec.mjs';
import {
  auditRetentionCase, registerRetentionPlan, runExpiryArchive, verifyArchive,
} from '../casebook/archive.mjs';

const HELP = [
  'relay-inspect ingest <case-directory> <capture> [<capture> ...]',
  'relay-inspect audit <case-directory>',
  'relay-inspect inspect <case-directory> <ticket>',
  'relay-inspect records <case-directory> <capture-digest> <start> [<end>]',
  'relay-inspect pin <case-directory>',
  'relay-inspect audit-pin <case-directory> <pin-object-digest>',
  'relay-inspect seal <case-directory>',
  'relay-inspect export <case-directory> <capsule-object-digest>',
  'relay-inspect verify <capsule-file>',
  'relay-inspect compare <before-capsule> <after-capsule>',
  'relay-inspect retention-plan <case-directory> <plan-file>',
  'relay-inspect archive <case-directory> <plan-object-digest> <at-ns>',
  'relay-inspect retention-status <case-directory>',
  'relay-inspect archive-verify <case-directory> <archive-object-digest>',
  '(aliases: expire|purge -> archive; archive-status|retention-audit -> retention-status; verify-archive -> archive-verify)',
].join('\n');

function expectArgs(action, values, minimum, maximum = minimum) {
  if (values.length < minimum || values.length > maximum || values.some(value => value.length === 0)) {
    throw new TraceError('USAGE', 'Invalid argument count for ' + action, { usage: HELP });
  }
}

function json(value) {
  process.stdout.write(JSON.stringify(value, null, 2) + '\n');
}

async function main([action, ...args]) {
  switch (action) {
    case undefined:
    case 'help':
    case '--help':
      expectArgs('help', args, 0);
      process.stdout.write(HELP + '\n');
      return 0;
    case 'ingest': {
      expectArgs(action, args, 2, 257);
      const result = await ingestFiles(args[0], args.slice(1));
      json(result);
      return result.rejected ? 1 : 0;
    }
    case 'audit': {
      expectArgs(action, args, 1);
      const report = await auditCase(args[0]);
      json(report);
      return report.findings.length ? 1 : 0;
    }
    case 'inspect': {
      expectArgs(action, args, 2);
      const report = await inspectTicket(args[0], args[1]);
      json(report);
      return report.findings.length ? 1 : 0;
    }
    case 'records':
      expectArgs(action, args, 3, 4);
      json(await inspectRecords(...args));
      return 0;
    case 'pin':
      expectArgs(action, args, 1);
      json(await pinCase(args[0]));
      return 0;
    case 'audit-pin': {
      expectArgs(action, args, 2);
      const report = await auditPin(...args);
      json(report);
      return report.findings.length ? 1 : 0;
    }
    case 'seal':
      expectArgs(action, args, 1);
      json(await sealCase(args[0]));
      return 0;
    case 'export':
      expectArgs(action, args, 2);
      process.stdout.write(await exportCapsule(args[0], args[1]));
      return 0;
    case 'verify':
      expectArgs(action, args, 1);
      json(await verifyFile(args[0]));
      return 0;
    case 'compare':
      expectArgs(action, args, 2);
      json(await compareFiles(...args));
      return 0;
    case 'retention-plan': {
      expectArgs(action, args, 2);
      const planBytes = await readBounded(args[1], MAX_PLAN_BYTES);
      json(await registerRetentionPlan(args[0], planBytes));
      return 0;
    }
    case 'archive':
    case 'expire':
    case 'purge': {
      expectArgs(action, args, 3);
      json(await runExpiryArchive(args[0], args[1], args[2]));
      return 0;
    }
    case 'retention-status':
    case 'archive-status':
    case 'retention-audit': {
      expectArgs('retention-status', args, 1);
      const report = await auditRetentionCase(args[0]);
      json(report);
      return report.findings.length ? 1 : 0;
    }
    case 'archive-verify':
    case 'verify-archive': {
      expectArgs('archive-verify', args, 2);
      const report = await verifyArchive(args[0], args[1]);
      json(report);
      return report.ok ? 0 : 1;
    }
    default:
      throw new TraceError('USAGE', 'Unknown command: ' + action, { usage: HELP });
  }
}

try {
  process.exitCode = await main(process.argv.slice(2));
} catch (error) {
  if (error instanceof TraceError) {
    process.stderr.write(JSON.stringify({ error: error.code, message: error.message, ...error.details }) + '\n');
  } else if (typeof error.code === 'string') {
    process.stderr.write(JSON.stringify({ error: error.code, message: 'Could not access evidence files' }) + '\n');
  } else {
    process.stderr.write('Unexpected failure: ' + error.message + '\n');
  }
  process.exitCode = error.code === 'USAGE' ? 2 : 1;
}
