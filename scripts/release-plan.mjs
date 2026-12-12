import { execFileSync } from 'node:child_process';
import { appendFileSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const releaseTag = /^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const gitSha = /^[0-9a-f]{40}$/;

export function resolveReleasePlan({ event, ref, eventSha, checkoutSha, requestedSha, version, lookup }) {
  if (!gitSha.test(eventSha) || checkoutSha !== eventSha) {
    throw new Error('Checkout does not match the event commit');
  }
  if (event !== 'release' && !(event === 'workflow_dispatch' && requestedSha)) {
    return { source_sha: checkoutSha };
  }
  const tag = ref.startsWith('refs/tags/') ? ref.slice('refs/tags/'.length) : '';
  if (!releaseTag.test(tag) || tag !== `v${version}`) {
    throw new Error('Release ref must be a version tag matching package.json');
  }
  if (event === 'workflow_dispatch' && (!gitSha.test(requestedSha) || requestedSha !== eventSha)) {
    throw new Error('Dispatch must target the exact release commit');
  }
  const { tagCommit, release } = lookup(tag);
  if (tagCommit !== eventSha) {
    throw new Error('Remote release tag does not point at the event commit');
  }
  if (!release || release.tag_name !== tag || release.draft !== false ||
      typeof release.prerelease !== 'boolean' || !Number.isSafeInteger(release.id) ||
      release.id <= 0 || typeof release.published_at !== 'string' || !release.published_at) {
    throw new Error('A published GitHub release with complete metadata is required');
  }
  return {
    source_sha: checkoutSha,
    release_tag: tag,
    release_id: String(release.id),
    npm_tag: release.prerelease ? 'next' : 'latest',
  };
}

function run(env) {
  const command = (file, args) => execFileSync(file, args, { encoding: 'utf8' }).trim();
  const checkoutSha = command('git', ['rev-parse', 'HEAD']);
  const { version } = JSON.parse(readFileSync('package.json', 'utf8'));
  const plan = resolveReleasePlan({
    event: env.GITHUB_EVENT_NAME,
    ref: env.GITHUB_REF ?? '',
    eventSha: env.GITHUB_SHA ?? '',
    checkoutSha,
    requestedSha: env.REQUESTED_RELEASE_SHA,
    version,
    lookup(tag) {
      // Fetch the remote tag afresh, including its peeled commit when annotated.
      command('git', ['fetch', '--no-tags', 'origin', `refs/tags/${tag}`]);
      const tagCommit = command('git', ['rev-parse', '--verify', 'FETCH_HEAD^{commit}']);
      const release = JSON.parse(command('gh', ['api', `repos/${env.GITHUB_REPOSITORY}/releases/tags/${tag}`]));
      return { tagCommit, release };
    },
  });
  if (env.VERIFY_PUBLISH_PLAN === 'true' &&
      (!plan.release_tag || plan.release_tag !== env.VERIFIED_RELEASE_TAG ||
       plan.release_id !== env.VERIFIED_RELEASE_ID || plan.npm_tag !== env.VERIFIED_NPM_TAG)) {
    throw new Error('Release identity or npm channel changed after the build was planned');
  }
  if (env.GITHUB_OUTPUT) {
    appendFileSync(env.GITHUB_OUTPUT, Object.entries(plan).map(([key, value]) => `${key}=${value}\n`).join(''));
  }
  console.log(JSON.stringify(plan));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    run(process.env);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
