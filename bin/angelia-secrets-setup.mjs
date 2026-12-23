#!/usr/bin/env node
// One command that sets up the plugin: on a Mac as the user, on Linux with sudo.
import { runSetup } from '../src/setup/index.mjs';

process.exitCode = await runSetup(process.argv.slice(2));
