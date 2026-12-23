#!/usr/bin/env node
import { runSecretsCli } from '../src/cli/secrets-cli.mjs';

process.exitCode = await runSecretsCli(process.argv.slice(2));
