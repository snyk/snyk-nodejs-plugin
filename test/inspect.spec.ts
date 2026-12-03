import { InvalidUserInputError } from 'snyk-nodejs-lockfile-parser';
import { inspect } from '../lib/index';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

describe('inspect', () => {
  const originalCurrentWorkingDirectory = process.cwd();

  afterEach(() => {
    process.chdir(originalCurrentWorkingDirectory);
  });

  describe('lockfile-based projects', () => {
    it.each([
      {
        packageManager: 'pnpm',
        lockFileVersion: '5',
        fixture: 'simple-app',
        targetFile: 'pnpm-lock.yaml',
      },
      {
        packageManager: 'pnpm',
        lockFileVersion: '6',
        fixture: 'simple-app',
        targetFile: 'pnpm-lock.yaml',
      },
      {
        packageManager: 'pnpm',
        lockFileVersion: '9',
        fixture: 'simple-app',
        targetFile: 'pnpm-lock.yaml',
      },
      {
        packageManager: 'npm',
        lockFileVersion: '2',
        fixture: 'simple-app',
        targetFile: 'package-lock.json',
      },
      {
        packageManager: 'yarn',
        lockFileVersion: '1',
        fixture: 'simple-app',
        targetFile: 'yarn.lock',
      },
      {
        packageManager: 'yarn',
        lockFileVersion: '2',
        fixture: 'simple-app',
        targetFile: 'yarn.lock',
      },
    ])(
      'should build valid dep graph for $packageManager, lockfile version = $lockFileVersion, fixture = $fixture',
      async ({ packageManager, lockFileVersion, fixture, targetFile }) => {
        const fixturePath = path.resolve(
          __dirname,
          'fixtures',
          packageManager,
          `lock-v${lockFileVersion}`,
          fixture,
        );
        process.chdir(fixturePath);

        const result = await inspect('.', targetFile, {});
        expect(result.plugin.name).toEqual('snyk-nodejs-lockfile-parser');
        expect(result.scannedProjects.length).toEqual(1);
        expect(result.scannedProjects[0].depGraph?.toJSON()).not.toEqual({});
      },
    );

    it('should build valid dep graph for a pnpm 11 multi-document lockfile (env document + dependency document)', async () => {
      const fixturePath = path.resolve(
        __dirname,
        'fixtures',
        'pnpm',
        'lock-v9-multidoc',
        'simple-app',
      );
      process.chdir(fixturePath);

      const result = await inspect('.', 'pnpm-lock.yaml', {});
      expect(result.scannedProjects.length).toEqual(1);
      const pkgNames = result.scannedProjects[0].depGraph
        ?.getDepPkgs()
        .map((pkg) => pkg.name);
      expect(pkgNames).toContain('is-odd');
      // env-document packages (pnpm's own toolchain) must not leak in
      expect(pkgNames).not.toContain('pnpm');
      expect(pkgNames).not.toContain('@pnpm/exe');
    });

    it('GIVEN includeComponentMetadata for an npm project THEN dep-graph nodes carry hash and distribution:url labels', async () => {
      const fixturePath = path.resolve(
        __dirname,
        'fixtures',
        'npm',
        'lock-v2',
        'simple-app',
      );
      process.chdir(fixturePath);

      const withMetadata = await inspect('.', 'package-lock.json', {
        includeComponentMetadata: true,
      });
      const metaNodes = withMetadata.scannedProjects[0].depGraph
        ?.toJSON()
        .graph.nodes.filter((node) => node.nodeId !== 'root-node');
      expect(metaNodes && metaNodes.length).toBeGreaterThan(0);
      metaNodes?.forEach((node) => {
        expect(node.info?.labels?.['hash:sha-512']).toMatch(/^[0-9a-f]{128}$/);
        expect(node.info?.labels?.['distribution:url']).toMatch(/^https:\/\//);
      });

      // Without the flag the labels must be absent.
      const withoutMetadata = await inspect('.', 'package-lock.json', {});
      withoutMetadata.scannedProjects[0].depGraph
        ?.toJSON()
        .graph.nodes.forEach((node) => {
          expect(node.info?.labels?.['hash:sha-512']).toBeUndefined();
          expect(node.info?.labels?.['distribution:url']).toBeUndefined();
        });
    });

    it('GIVEN includeComponentMetadata for an npm lockfile v1 project THEN depTree nodes carry hash and distribution:url labels', async () => {
      const fixturePath = path.resolve(
        __dirname,
        'fixtures',
        'npm',
        'lock-v1',
        'mixed-hashes',
      );
      process.chdir(fixturePath);

      const result = await inspect('.', 'package-lock.json', {
        includeComponentMetadata: true,
      });
      // npm v1 is parsed via the legacy depTree path, not a DepGraph.
      const depTree = result.scannedProjects[0].depTree as any;
      expect(depTree).toBeDefined();

      const accepts = depTree.dependencies['accepts'];
      expect(accepts.labels['hash:sha-512']).toMatch(/^[0-9a-f]{128}$/);
      expect(accepts.labels['distribution:url']).toBe(
        'https://registry.npmjs.org/accepts/-/accepts-1.3.7.tgz',
      );

      // sha1 integrity (typical of v1 lockfiles) -> hash:sha-1.
      const ansiRegex = depTree.dependencies['ansi-regex'];
      expect(ansiRegex.labels['hash:sha-1']).toMatch(/^[0-9a-f]{40}$/);
      expect(ansiRegex.labels['distribution:url']).toBe(
        'https://registry.npmjs.org/ansi-regex/-/ansi-regex-2.1.1.tgz',
      );

      // Without the flag the labels must be absent.
      const withoutMetadata = await inspect('.', 'package-lock.json', {});
      const acceptsNoMeta = (withoutMetadata.scannedProjects[0].depTree as any)
        .dependencies['accepts'];
      expect(acceptsNoMeta.labels?.['hash:sha-512']).toBeUndefined();
      expect(acceptsNoMeta.labels?.['distribution:url']).toBeUndefined();
    });

    it('GIVEN includeComponentMetadata for a yarn v1 project THEN dep-graph nodes carry hash and distribution:url labels', async () => {
      const fixturePath = path.resolve(
        __dirname,
        'fixtures',
        'yarn',
        'lock-v1',
        'simple-app',
      );
      process.chdir(fixturePath);

      const withMetadata = await inspect('.', 'yarn.lock', {
        includeComponentMetadata: true,
      });
      const metaNodes = withMetadata.scannedProjects[0].depGraph
        ?.toJSON()
        .graph.nodes.filter((node) => node.nodeId !== 'root-node');
      expect(metaNodes && metaNodes.length).toBeGreaterThan(0);
      metaNodes?.forEach((node) => {
        expect(node.info?.labels?.['hash:sha-512']).toMatch(/^[0-9a-f]{128}$/);
        // fragment stripped -> clean tarball URL (no '#').
        expect(node.info?.labels?.['distribution:url']).toMatch(
          /^https:\/\/[^#]+$/,
        );
      });

      // Without the flag the labels must be absent.
      const withoutMetadata = await inspect('.', 'yarn.lock', {});
      withoutMetadata.scannedProjects[0].depGraph
        ?.toJSON()
        .graph.nodes.forEach((node) => {
          expect(node.info?.labels?.['hash:sha-512']).toBeUndefined();
          expect(node.info?.labels?.['distribution:url']).toBeUndefined();
        });
    });

    it('GIVEN includeComponentMetadata for a yarn berry project THEN labels are deferred (absent)', async () => {
      const fixturePath = path.resolve(
        __dirname,
        'fixtures',
        'yarn',
        'lock-v2',
        'simple-app',
      );
      process.chdir(fixturePath);

      const result = await inspect('.', 'yarn.lock', {
        includeComponentMetadata: true,
      });
      result.scannedProjects[0].depGraph
        ?.toJSON()
        .graph.nodes.forEach((node) => {
          expect(node.info?.labels?.['hash:sha-512']).toBeUndefined();
          expect(node.info?.labels?.['hash:sha-1']).toBeUndefined();
          expect(node.info?.labels?.['distribution:url']).toBeUndefined();
        });
    });

    it('should throw error trying to scan a pnpm workspace as a simple file', async () => {
      const packageManager = 'pnpm',
        lockFileVersion = '9',
        fixture = 'workspace-with-cross-ref',
        targetFile = 'pnpm-lock.yaml';
      const fixturePath = path.resolve(
        __dirname,
        'fixtures',
        packageManager,
        `lock-v${lockFileVersion}`,
        fixture,
      );
      process.chdir(fixturePath);

      await expect(() => inspect('.', targetFile, {})).rejects.toThrow(
        new InvalidUserInputError(
          'Both `pnpm-lock.yaml` and `pnpm-workspace.yaml` were found in ' +
            fixturePath +
            '.\n' +
            'Please run your command again specifying `--all-projects` flag.',
        ),
      );
    });

    describe('pnpm-workspace.yaml next to a single-project lockfile', () => {
      const fixturePath = path.resolve(
        __dirname,
        'fixtures',
        'pnpm',
        'lock-v9',
        'simple-app',
      );
      let workspaceDir: string;

      beforeEach(() => {
        workspaceDir = fs.mkdtempSync(
          path.join(os.tmpdir(), 'pnpm-config-only-'),
        );
        fs.copyFileSync(
          path.join(fixturePath, 'package.json'),
          path.join(workspaceDir, 'package.json'),
        );
        fs.copyFileSync(
          path.join(fixturePath, 'pnpm-lock.yaml'),
          path.join(workspaceDir, 'pnpm-lock.yaml'),
        );
      });

      afterEach(() => {
        fs.rmSync(workspaceDir, { recursive: true, force: true });
      });

      it.each([
        '',
        '# settings only\n',
        'onlyBuiltDependencies:\n  - esbuild\n',
        'packages: []\n',
      ])(
        'scans one project when the lockfile has only the root importer (%j)',
        async (workspaceContents) => {
          fs.writeFileSync(
            path.join(workspaceDir, 'pnpm-workspace.yaml'),
            workspaceContents,
          );

          const result = await inspect(workspaceDir, 'pnpm-lock.yaml', {});
          expect(result.scannedProjects.length).toEqual(1);
          expect(result.scannedProjects[0].depGraph?.toJSON()).not.toEqual({});
        },
      );
    });

    describe('pnpm lockfile that lists projects other than the root', () => {
      // pnpm 8 and 9 treat an empty workspace file as "every subdirectory is a
      // package". These lockfiles were written by pnpm 8.15.9 (lockfile v6) and
      // 9.15.9 (v9) from an empty pnpm-workspace.yaml plus `packages/sub`, so
      // they have the importers `.` and `packages/sub`.
      it.each(['lock-v6', 'lock-v9'])(
        'refuses a single-project scan for an empty workspace file (%s)',
        async (lockfileDir) => {
          const fixturePath = path.resolve(
            __dirname,
            'fixtures',
            'pnpm',
            lockfileDir,
            'workspace-empty-file',
          );
          await expect(
            inspect(fixturePath, 'pnpm-lock.yaml', {}),
          ).rejects.toThrow(
            new InvalidUserInputError(
              'Both `pnpm-lock.yaml` and `pnpm-workspace.yaml` were found in ' +
                fixturePath +
                '.\n' +
                'Please run your command again specifying `--all-projects` flag.',
            ),
          );
        },
      );

      it('refuses a single-project scan when the lockfile repeats a key', async () => {
        // The lockfile parser accepts a repeated key (the last one wins), so
        // this check must too, or a hand-merged lockfile would scan root only.
        const fixturePath = path.resolve(
          __dirname,
          'fixtures',
          'pnpm',
          'lock-v9',
          'workspace-empty-file',
        );
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pnpm-dup-key-'));
        try {
          fs.cpSync(fixturePath, dir, { recursive: true });
          const lockfilePath = path.join(dir, 'pnpm-lock.yaml');
          fs.writeFileSync(
            lockfilePath,
            fs
              .readFileSync(lockfilePath, 'utf-8')
              .replace(
                '  autoInstallPeers: true\n',
                '  autoInstallPeers: true\n  autoInstallPeers: true\n',
              ),
          );

          await expect(inspect(dir, 'pnpm-lock.yaml', {})).rejects.toThrow(
            'Both `pnpm-lock.yaml` and `pnpm-workspace.yaml` were found',
          );
        } finally {
          fs.rmSync(dir, { recursive: true, force: true });
        }
      });

      it('scans the root project when there is no workspace file', async () => {
        const fixturePath = path.resolve(
          __dirname,
          'fixtures',
          'pnpm',
          'lock-v9',
          'workspace-empty-file',
        );
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pnpm-no-ws-'));
        try {
          for (const file of ['package.json', 'pnpm-lock.yaml']) {
            fs.copyFileSync(path.join(fixturePath, file), path.join(dir, file));
          }

          const result = await inspect(dir, 'pnpm-lock.yaml', {});
          expect(result.scannedProjects.length).toEqual(1);
          const pkgNames = result.scannedProjects[0]
            .depGraph!.getPkgs()
            .map((pkg) => pkg.name);
          expect(pkgNames).toContain('ms');
          expect(pkgNames).not.toContain('debug');
        } finally {
          fs.rmSync(dir, { recursive: true, force: true });
        }
      });
    });
  });
});
