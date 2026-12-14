# Providers pinned; state in $STATE_DIR (scripts/deploy.sh passes -backend-config=path=$STATE_DIR/terraform.tfstate),
# never in the repository. The Fastly provider reads the token from FASTLY_API_KEY, which deploy.sh sets from the
# reader's `fastly auth login`.
terraform {
  required_version = ">= 1.7.0" # mock_provider, in infra/tests/, needs 1.7

  backend "local" {}

  required_providers {
    fastly = {
      source  = "fastly/fastly"
      version = "10.2.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "3.9.1"
    }
  }
}

provider "fastly" {}
