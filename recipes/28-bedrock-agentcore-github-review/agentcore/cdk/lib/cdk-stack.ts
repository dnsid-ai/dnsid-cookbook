import { AgentCoreApplication, type AgentCoreApplicationProps } from '@aws/agentcore-cdk';
import { CfnOutput, Stack, type StackProps, aws_secretsmanager as sm } from 'aws-cdk-lib';
import { Construct } from 'constructs';

export interface AgentCoreStackProps extends StackProps {
  application: AgentCoreApplicationProps;
}

function requiredEnv(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) {
    throw new Error(`${name} must be set before deploying GitHubReviewBot.`);
  }
  return value;
}

export class AgentCoreStack extends Stack {
  public readonly application: AgentCoreApplication;

  constructor(scope: Construct, id: string, props: AgentCoreStackProps) {
    super(scope, id, props);

    // The application creates the gateway, so bind its JWT checks before construction.
    const { spec } = props.application;
    if (spec.agentCoreGateways.length || spec.runtimes.length) {
      const authorizer = spec.agentCoreGateways.find(g => g.name === 'ReviewGateway')?.authorizerConfiguration
        ?.customJwtAuthorizer;
      if (!authorizer) throw new Error('ReviewGateway CUSTOM_JWT authorizer is required');
      authorizer.allowedAudience = [requiredEnv('REVIEW_GATEWAY_AUDIENCE')];
      authorizer.customClaims = [
        {
          inboundTokenClaimName: 'sub',
          inboundTokenClaimValueType: 'STRING',
          authorizingClaimMatchValue: {
            claimMatchOperator: 'EQUALS',
            claimMatchValue: { matchValueString: requiredEnv('BOT_DOMAIN') },
          },
        },
      ];
    }

    this.application = new AgentCoreApplication(this, 'Application', props.application);
    const runtime = this.application.runtimes.get('GitHubReviewBot');
    if (runtime) {
      const githubAppId = requiredEnv('GITHUB_APP_ID');
      const githubAppKeySecretName = requiredEnv('GITHUB_APP_KEY_SECRET_NAME');
      const botDomain = requiredEnv('BOT_DOMAIN');
      const gatewayAudience = requiredEnv('REVIEW_GATEWAY_AUDIENCE');
      const githubAppKeySecret = sm.Secret.fromSecretNameV2(this, 'GithubAppKeySecret', githubAppKeySecretName);
      githubAppKeySecret.grantRead(runtime);
      runtime.addEnvironmentVariable('GITHUB_APP_ID', githubAppId);
      runtime.addEnvironmentVariable('GITHUB_APP_KEY_SECRET_ARN', githubAppKeySecret.secretArn);
      runtime.addEnvironmentVariable('BOT_DOMAIN', botDomain);
      runtime.addEnvironmentVariable('REVIEW_GATEWAY_AUDIENCE', gatewayAudience);
    }

    new CfnOutput(this, 'StackNameOutput', {
      description: 'Name of the CloudFormation Stack',
      value: this.stackName,
    });
  }
}
