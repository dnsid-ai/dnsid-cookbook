#!/usr/bin/env node
import { readAgentCoreProject, resolveTargetStacks, transformAgentCoreJson } from '@aws/agentcore-cdk';
import { App } from 'aws-cdk-lib';
import { AgentCoreStack } from '../lib/cdk-stack';

const project = readAgentCoreProject();
if (!project.targets.length) {
  throw new Error('No deployment targets configured. Please define targets in agentcore/aws-targets.json');
}

const app = new App();
for (const stack of resolveTargetStacks(project)) {
  new AgentCoreStack(app, stack.stackName, {
    env: stack.env,
    tags: stack.tags,
    description: stack.description,
    application: transformAgentCoreJson(project.agentCoreJson, {
      projectRoot: project.projectRoot,
      credentials: stack.credentials,
      target: stack.target,
    }),
  });
}
app.synth();
