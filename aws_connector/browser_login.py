"""Launch official AWS CLI authentication on the local operator's computer."""
import os
import re
import shutil
import subprocess
import boto3


def login_command(profile, region):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}', profile or ''):
        raise ValueError('Use a profile name containing letters, numbers, dots, underscores or hyphens.')
    if not re.fullmatch(r'[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+', region or ''):
        raise ValueError('Choose a valid AWS region.')
    executable = shutil.which('aws')
    if not executable:
        raise RuntimeError('AWS CLI v2 is required on this computer. Install or update it once.')
    # Read configuration without resolving potentially expired credentials.
    config = boto3.Session()._session.full_config.get('profiles', {}).get(profile, {})
    if config.get('role_arn') or config.get('credential_process') or config.get('web_identity_token_file'):
        raise ValueError('This profile delegates authentication. Sign in using its underlying source or Identity Center profile.')
    sso = bool(config.get('sso_session') or config.get('sso_start_url'))
    return [executable, *(['sso', 'login'] if sso else ['login']), '--profile', profile, '--region', region, '--no-cli-pager']


def browser_login(profile, region):
    command = login_command(profile, region)
    env = os.environ.copy()
    env['AWS_PAGER'] = ''
    env['AWS_CLI_AUTO_PROMPT'] = 'off'
    # Do not expose CLI output (it may contain authorization URLs or codes).
    # No shell and no interactive terminal fallback. AWS owns browser authentication.
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env=env, timeout=300, check=False)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError('AWS sign-in timed out. Close the old sign-in tab and retry.') from exc
    if result.returncode:
        raise RuntimeError(f'AWS browser sign-in failed (CLI exit code {result.returncode}). Finish browser authorization, ensure AWS CLI v2 is current, or create a new profile if AWS requires confirmation to replace an existing identity. Existing profiles are never overwritten automatically.')
