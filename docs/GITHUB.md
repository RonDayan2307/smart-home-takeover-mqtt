# Create the GitHub project from the Desktop folder

Only after `scripts/capture-current-state.sh`, reviewing contents, and `scripts/preflight-git.sh`:

```bash
cd ~/Desktop/pi5-mqtt-project

git init -b main
git add README.md .gitignore docs mac raspberry-pi scripts
git diff --cached --name-only
bash scripts/preflight-git.sh
# Inspect all staged content, not just paths:
git diff --cached
# Commit only after you have verified no sensitive data appears:
git commit -m "Document Raspberry Pi MQTT broker initial secure configuration"
```

To create a **private** GitHub repository (requires the GitHub CLI `gh` and its auth):

```bash
# If needed on macOS with Homebrew: brew install gh
gh auth login

gh repo create pi5-mqtt-project --private --source=. --remote=origin --push
```

That creates the remote in the currently authenticated GitHub account. Use `gh repo view --web` to open it.

**Caution:** `.gitignore` is not a substitute for content review and cannot erase secrets previously committed. Avoid using `git add -A` until you are certain the repository contains no secrets. See GitHub's official CLI docs: https://cli.github.com/manual/gh_repo_create and sensitive-data guidance: https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository .

GitHub integration in ChatGPT requires a separate explicit connection. The provided repo can be published with `gh` without involving ChatGPT.
