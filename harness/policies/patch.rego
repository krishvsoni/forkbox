package forkbox.patch

import rego.v1

decision := {"blocked": blocked}

blocked contains {"path": path, "reason": reason} if {
	some path in input.files
	some reason in reasons(lower(path))
}

reasons(path) := found if {
	parts := split(path, "/")
	name := parts[count(parts) - 1]
	found := (by_name(name) | by_folder(parts)) | by_shape(name)
}

by_name(name) := {reason | some reason, names in protected_names; name in names}

by_folder(parts) := {reason |
	some reason, folders in protected_folders
	some part in parts
	part in folders
} | {"git or repository automation" |
	some part in parts
	startswith(part, ".git")
}

by_shape(name) := {reason |
	some reason, patterns in protected_shapes
	some pattern in patterns
	regex.match(pattern, name)
}

protected_folders := {
	"ci workflow": {".circleci", ".buildkite", ".woodpecker", ".semaphore", ".teamcity", ".tekton"},
	"hook": {".husky", ".devcontainer", ".vscode", ".idea", ".claude", ".cursor"},
	"build": {".cargo", ".mvn", "buildsrc"},
}

protected_names := {
	"ci workflow": {
		".travis.yml", ".drone.yml", ".woodpecker.yml", ".cirrus.yml", "appveyor.yml", ".appveyor.yml",
		"bitbucket-pipelines.yml", "azure-pipelines.yml", "cloudbuild.yaml", "cloudbuild.yml",
		"buildspec.yml", "codeowners",
	},
	"hook": {
		".pre-commit-config.yaml", ".pre-commit-hooks.yaml", "lefthook.yml", ".lefthook.yml",
		"lefthook.yaml", ".envrc", ".mcp.json",
	},
	"build": {
		"package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
		"pnpm-workspace.yaml", "bun.lock", "bun.lockb", ".npmrc", ".yarnrc", ".yarnrc.yml", ".pnpmfile.cjs",
		"makefile", "gnumakefile", "justfile", ".justfile", "taskfile.yml", "taskfile.yaml", "rakefile",
		"cmakelists.txt", "meson.build", "build.rs", "cargo.toml", "cargo.lock", "rust-toolchain",
		"rust-toolchain.toml", "setup.py", "setup.cfg", "pyproject.toml", "pipfile", "pipfile.lock",
		"poetry.lock", "uv.lock", "tox.ini", "noxfile.py", "pom.xml", "gradlew", "gradlew.bat", "mvnw",
		"mvnw.cmd", "gradle-wrapper.properties", "gemfile", "gemfile.lock", "composer.json",
		"composer.lock", "go.mod", "go.sum", "build", "build.bazel", "workspace", "module.bazel",
		"binding.gyp", "turbo.json", "nx.json", "vercel.json", "netlify.toml", "procfile",
	},
}

protected_shapes := {
	"ci workflow": {`^jenkinsfile`},
	"hook": {`^(pre|post)?(install|uninstall|pack|publish|prepare)\.[a-z]+$`, `^(pre|post)-(commit|push|merge|checkout|receive)`},
	"build": {
		`^(dockerfile|containerfile)`, `\.dockerfile$`, `^(docker-)?compose(\..+)?\.ya?ml$`,
		`^build\.(sh|bash|ps1|cmd|bat|js|cjs|mjs|ts|py|xml|zig)$`, `\.mk$`, `\.cmake$`, `\.gradle(\.kts)?$`,
		`^requirements.*\.txt$`, `\.(csproj|fsproj|vbproj|vcxproj|targets|props|gemspec|bzl)$`,
		`^(vite|vitest|webpack|rollup|esbuild|babel|jest|next|nuxt|metro|postcss|tailwind|eslint|svelte|astro|tsup)\.config\.`,
		`^(gulpfile|gruntfile)\.`, `^\.(babelrc|eslintrc)`,
	},
}
