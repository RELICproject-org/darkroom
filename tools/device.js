#!/usr/bin/env node
// Manage which devices may use this vault. Run ON THE VAULT MAC (it edits the local database):
//   npm run device -- add "Lead laptop" --lead      register the first team-lead device
//   npm run device -- add "Phone 2"                 register a member device
//   npm run device -- list
//   npm run device -- revoke <device id>
// A new device's token is printed ONCE. Hand it over in person or by Signal disappearing message.
'use strict';
const { openDb } = require('../server/db');
const { createDevices } = require('../server/devices');
const devices = createDevices(openDb());
const [cmd, ...rest] = process.argv.slice(2);
const fmt = (t) => t ? new Date(t).toISOString().replace('T', ' ').slice(0, 16) : '—';
try {
  if (cmd === 'add') {
    const lead = rest.includes('--lead'), name = rest.filter(a => a !== '--lead').join(' ');
    const d = devices.register(name, lead ? 'lead' : 'member', 'vault-host');
    process.stdout.write('Registered ' + d.role + ' device "' + d.name + '" (id ' + d.id + ').\n\n  ACCESS TOKEN (shown once, never stored):\n  ' + d.token + '\n\n' +
      'Give it to that device\'s owner in person or by Signal disappearing message. If it\'s lost, revoke and add again.\n');
  } else if (cmd === 'list') {
    const l = devices.list();
    if (!l.length) process.stdout.write('No devices registered.\n');
    l.forEach(d => process.stdout.write((d.revoked_at ? '[revoked] ' : '') + d.role.padEnd(6) + ' ' + d.name.padEnd(24) + ' ' + d.id + '  last seen ' + fmt(d.last_seen_at) + '\n'));
  } else if (cmd === 'revoke') {
    devices.revoke(rest[0]);
    process.stdout.write('Revoked. That device can no longer reach the vault (effective immediately).\n');
  } else {
    process.stdout.write('Usage: npm run device -- add "<name>" [--lead] | list | revoke <id>\n');
    process.exit(cmd ? 1 : 0);
  }
} catch (e) { process.stdout.write('Error: ' + e.message + '\n'); process.exit(1); }
