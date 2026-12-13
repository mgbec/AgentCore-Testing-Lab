# providers.tf

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project   = "agentcore-pentest-lab"
      ManagedBy = "terraform"
      Ephemeral = "true"
      Owner     = var.owner_tag
    }
  }
}
