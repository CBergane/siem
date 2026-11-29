# Frozen reviewed CSS release policy

For the first release, the shared, authentication and landing bundles in
`static/css/` are version-controlled release artifacts. The owner approved this
policy after R4 reproduced deterministic shared CSS that differs materially from
the reviewed UI. Current Tailwind input does **not** regenerate the approved
shared bundle. Source reconciliation remains deferred.

The Docker assets stage copies static files and runs
`sha256sum --check scripts/reviewed-css.sha256`. Missing or changed reviewed
bundles fail the build. It does not run npm or Tailwind. The Python stage copies
that verified static tree; R3's WhiteNoise manifest backend performs production
collection explicitly afterward. Media storage and R2 admission stay unchanged.

The approved shared bundle is `static/css/output.css`, 30,157 bytes, SHA-256
`dacc111d9b695b9e0083061a6b568a3ac5ee454d3a3c7719f695eccd640aa3cf`.
The checksum file also protects the existing reviewed auth and landing bundles.
Maintained UI CSS, vendor assets, licenses and provenance are copied unchanged.

## Staged comparisons and intentional updates

Keep `input.css`, both overlay input files, Tailwind configuration, package/lock
files and `scripts/build_css.js`. The existing npm build/watch commands remain
comparison tools and overwrite their output path: **never run them in the
reviewed working tree**. Use a disposable source snapshot with the locked module
tree. After a reviewed source commit, for example:

```sh
comparison_dir=$(mktemp -d)
git archive HEAD | tar -x -C "$comparison_dir"
(cd "$comparison_dir" && npm ci && npm run build)
```

For uncommitted work, prepare an explicit public-input snapshot instead; HEAD
does not contain untracked/uncommitted inputs. Record Node/npm versions, lock and
dependency identities, input hashes and repeated output hashes. Existing
`build_css.js inspect/environment/reproduce` remain available; historical
reproduction is forensic evidence, not the normal image build. The inactive
landing input is not the full reviewed landing bundle.

An intentional frozen-artifact update requires separate review: stage source
reconciliation outside the working tree, compare every CSS and dependency change,
obtain real browser evidence against the reviewed layout/navigation/responsive
baseline, and approve the exact new artifact bytes. Only then update the artifact
and its checksum together in a reviewed change. Never relax checksum verification
or automatically accept the current 43,125-byte shared candidate. Re-run guard
positive/negative tests, the full image build, context privacy canaries,
collectstatic, static HTTP checks and relevant frontend tests before acceptance.

Run focused guard tests with `node --test scripts/frozen_assets.test.js`.
Build-time verification uses standard SHA-256 tooling and needs no Node packages.
