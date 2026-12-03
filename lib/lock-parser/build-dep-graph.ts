import * as path from 'path';
import * as fs from 'fs';
import * as lockFileParser from 'snyk-nodejs-lockfile-parser';
import {
  NodeLockfileVersion,
  InvalidUserInputError,
  ProjectParseOptions,
} from 'snyk-nodejs-lockfile-parser';
import { DepGraph } from '@snyk/dep-graph';
import * as baseDebug from 'debug';

const debug = baseDebug('snyk-nodejs-plugin');

// pnpm records every project it installed in the `importers` section of the
// lockfile. The root project is `.`. Any other key means a multi-package workspace.
// This reads the lockfile with the same parser the scan uses, so both agree on
// what the file contains.
function pnpmLockfileHasWorkspaceImporters(
  content: string,
  lockfileVersion: NodeLockfileVersion,
): boolean {
  const { importers } = lockFileParser.getPnpmLockfileParser(
    content,
    lockfileVersion,
  );
  return Object.keys(importers ?? {}).some((key) => key !== '.');
}

export async function buildDepGraph(
  root: string,
  manifestFilePath: string,
  lockfilePath: string,
  lockfileVersion: NodeLockfileVersion,
  options: ProjectParseOptions,
): Promise<DepGraph> {
  const manifestFileFullPath = path.resolve(root, manifestFilePath);
  const lockFileFullPath = path.resolve(root, lockfilePath);

  if (!fs.existsSync(manifestFileFullPath)) {
    throw new InvalidUserInputError(
      'Target file package.json not found at ' +
        `location: ${manifestFileFullPath}`,
    );
  }
  if (!fs.existsSync(lockFileFullPath)) {
    throw new InvalidUserInputError(
      'Lockfile not found at location: ' + lockFileFullPath,
    );
  }

  const manifestFileContents = fs.readFileSync(manifestFileFullPath, 'utf-8');
  const lockFileContents = fs.readFileSync(lockFileFullPath, 'utf-8');

  const workspaceRootPath = path.parse(lockFileFullPath).dir;
  const workspaceFileFullPath = path.resolve(
    workspaceRootPath,
    'pnpm-workspace.yaml',
  );

  if (
    options.includeComponentMetadata &&
    lockfileVersion !== NodeLockfileVersion.NpmLockV2 &&
    lockfileVersion !== NodeLockfileVersion.NpmLockV3 &&
    lockfileVersion !== NodeLockfileVersion.YarnLockV1
  ) {
    debug(
      `includeComponentMetadata is set but component-metadata labels ` +
        `(package hashes / distribution URLs) are not yet produced for ` +
        `lockfile version ${lockfileVersion}; ` +
        `only npm package-lock v2/v3 and yarn.lock v1 are supported ` +
        `(yarn berry is deferred)`,
    );
  }

  switch (lockfileVersion) {
    case NodeLockfileVersion.PnpmLockV5:
    case NodeLockfileVersion.PnpmLockV6:
    case NodeLockfileVersion.PnpmLockV9:
      // A workspace file alone is often only pnpm configuration. Refuse only
      // when pnpm also recorded projects other than the root in the lockfile.
      if (
        fs.existsSync(workspaceFileFullPath) &&
        pnpmLockfileHasWorkspaceImporters(lockFileContents, lockfileVersion)
      ) {
        throw new InvalidUserInputError(
          'Both `pnpm-lock.yaml` and `pnpm-workspace.yaml` were found in ' +
            workspaceRootPath +
            '.\n' +
            'Please run your command again specifying `--all-projects` flag.',
        );
      }
      return await lockFileParser.parsePnpmProject(
        manifestFileContents,
        lockFileContents,
        {
          includeDevDeps: options.includeDevDeps,
          includeOptionalDeps: options.includeOptionalDeps || true,
          includePeerDeps: true,
          pruneWithinTopLevelDeps: true,
          strictOutOfSync: options.strictOutOfSync,
        },
        lockfileVersion,
      );
    case NodeLockfileVersion.YarnLockV1:
      return await lockFileParser.parseYarnLockV1Project(
        manifestFileContents,
        lockFileContents,
        {
          includeDevDeps: options.includeDevDeps,
          includeOptionalDeps: options.includeOptionalDeps,
          includePeerDeps: options.includePeerDeps || false,
          pruneLevel: 'withinTopLevelDeps',
          strictOutOfSync: options.strictOutOfSync,
          includeComponentMetadata: options.includeComponentMetadata || false,
        },
      );
    case NodeLockfileVersion.YarnLockV2:
      return await lockFileParser.parseYarnLockV2Project(
        manifestFileContents,
        lockFileContents,
        {
          includeDevDeps: options.includeDevDeps,
          includeOptionalDeps: options.includeOptionalDeps,
          pruneWithinTopLevelDeps: true,
          strictOutOfSync: options.strictOutOfSync,
          // Threaded for a uniform API; berry component-metadata labels are deferred (no-op).
          includeComponentMetadata: options.includeComponentMetadata || false,
        },
      );
    case NodeLockfileVersion.NpmLockV2:
    case NodeLockfileVersion.NpmLockV3:
      return await lockFileParser.parseNpmLockV2Project(
        manifestFileContents,
        lockFileContents,
        options,
      );
    default:
      throw new Error('Failed to build dep graph from current project');
  }
}
