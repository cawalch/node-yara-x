import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { resolveReleasePlan } from '../scripts/release-plan.mjs';

const A = 'a'.repeat(40);
const B = 'b'.repeat(40);
const release = { id: 42, tag_name: 'v0.14.1', draft: false, prerelease: true, published_at: '2026-01-01T00:00:00Z' };
const args = {
  event: 'workflow_dispatch', eventSha: A, checkoutSha: A, requestedSha: A,
  ref: 'refs/tags/v0.14.1', version: '0.14.1',
  lookup: () => ({ tagCommit: A, release }),
};

test('normal pushes and no-input manual CI never read release metadata', () => {
  for (const event of ['push', 'pull_request', 'workflow_dispatch']) {
    assert.deepEqual(resolveReleasePlan({
      ...args, event, ref: 'refs/heads/main', requestedSha: '',
      lookup: () => assert.fail('normal CI attempted a release lookup'),
    }), { source_sha: A });
  }
});

test('release and explicit dispatch use the same validated GitHub dist-tag', () => {
  for (const event of ['release', 'workflow_dispatch']) {
    for (const prerelease of [true, false]) {
      assert.deepEqual(resolveReleasePlan({
        ...args, event, lookup: () => ({ tagCommit: A, release: { ...release, prerelease } }),
      }), { source_sha: A, release_id: '42', release_tag: 'v0.14.1', npm_tag: prerelease ? 'next' : 'latest' });
    }
  }
});

test('rejects wrong checkout, dispatch SHA, branch ref and package version', () => {
  for (const [patch, error] of [
    [{ checkoutSha: B }, /checkout/i], [{ requestedSha: B }, /exact release commit/],
    [{ ref: 'refs/heads/main' }, /version tag/], [{ version: '0.14.2' }, /version tag/],
    [{ ref: 'refs/tags/v0.14.1\nmalicious' }, /version tag/],
  ]) assert.throws(() => resolveReleasePlan({ ...args, ...patch }), error);
});

test('rejects an unrelated or incomplete release and a retargeted tag', () => {
  for (const invalid of [null, { ...release, draft: true }, { ...release, tag_name: 'v0.14.2' },
    { ...release, prerelease: null }, { ...release, id: 0 }, { ...release, published_at: null }]) {
    assert.throws(() => resolveReleasePlan({ ...args, lookup: () => ({ tagCommit: A, release: invalid }) }), /complete metadata/);
  }
  assert.throws(() => resolveReleasePlan({ ...args, lookup: () => ({ tagCommit: B, release }) }), /remote release tag/i);
});

test('CLI validates a real annotated tag after main moves; rejects changed release channel or tag', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'node-yara-release-plan-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const remote = join(root, 'source');
  const checked = join(root, 'checked');
  const bin = join(root, 'bin');
  mkdirSync(remote);
  mkdirSync(bin);
  const git = (cwd, ...argv) => execFileSync('git', argv, {
    cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
  git(remote, 'init', '-q', '-b', 'main');
  git(remote, 'config', 'user.name', 'Release test');
  git(remote, 'config', 'user.email', 'release-test@example.invalid');
  git(remote, 'config', 'commit.gpgsign', 'false');
  git(remote, 'config', 'tag.gpgsign', 'false');
  git(remote, 'config', 'core.hooksPath', bin);
  writeFileSync(join(remote, 'package.json'), '{"version":"0.14.1"}\n');
  git(remote, 'add', 'package.json');
  git(remote, 'commit', '-qm', 'Tag source');
  const tagged = git(remote, 'rev-parse', 'HEAD');
  git(remote, 'tag', '-a', 'v0.14.1', '-m', 'release');
  writeFileSync(join(remote, 'package.json'), '{"version":"0.14.2"}\n');
  git(remote, 'commit', '-qam', 'Advance main');
  const advanced = git(remote, 'rev-parse', 'HEAD');
  assert.notEqual(advanced, tagged);
  git(root, 'clone', '-q', remote, checked);
  git(checked, 'checkout', '--detach', '-q', tagged);
  writeFileSync(join(bin, 'gh'), '#!/bin/sh\n[ "$1 $2" = "api repos/example/repo/releases/tags/v0.14.1" ] || exit 2\nprintf "%s\\n" "$MOCK_RELEASE"\n', { mode: 0o755 });
  const output = join(root, 'github-output');
  const script = fileURLToPath(new URL('../scripts/release-plan.mjs', import.meta.url));
  const env = {
    ...process.env, PATH: bin + ':' + process.env.PATH,
    GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_REF: 'refs/tags/v0.14.1',
    GITHUB_SHA: tagged, REQUESTED_RELEASE_SHA: tagged, GITHUB_REPOSITORY: 'example/repo',
    GITHUB_OUTPUT: output, MOCK_RELEASE: JSON.stringify(release),
  };
  const run = (overrides = {}) => spawnSync(process.execPath, [script], {
    cwd: checked, encoding: 'utf8', env: { ...env, ...overrides },
  });
  const verified = run();
  assert.equal(verified.status, 0, verified.stderr);
  assert.deepEqual(Object.fromEntries(readFileSync(output, 'utf8').trim().split('\n').map((line) => line.split('='))), {
    source_sha: tagged, release_tag: 'v0.14.1', release_id: '42', npm_tag: 'next',
  });
  const changed = run({
    VERIFY_PUBLISH_PLAN: 'true', VERIFIED_RELEASE_TAG: 'v0.14.1', VERIFIED_RELEASE_ID: '42', VERIFIED_NPM_TAG: 'next',
    MOCK_RELEASE: JSON.stringify({ ...release, prerelease: false }),
  });
  assert.equal(changed.status, 1);
  assert.match(changed.stderr, /identity or npm channel changed/);
  git(remote, 'tag', '-f', 'v0.14.1', advanced);
  const moved = run();
  assert.equal(moved.status, 1);
  assert.match(moved.stderr, /remote release tag/i);
});
