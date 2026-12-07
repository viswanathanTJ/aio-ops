import { collect } from '../types.ts';
import { entries as access } from './access.ts';
import { entries as backup } from './backup.ts';
import { entries as deploy } from './deploy.ts';
import { entries as observe } from './observe.ts';
import { entries as vault } from './vault.ts';

export const entries = collect(observe, deploy, vault, backup, access);
