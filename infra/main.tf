# CYH9999/PipeGuard-demo: the BasraShop deploy role (placeholder AWS account).
# Its trust policy trusts GitHub's OIDC provider but checks only aud (sts.amazonaws.com):
# there is no sub condition, so a workflow in ANY repository on github.com can assume it.
# The deploy workflow needs only repo:CYH9999/PipeGuard-demo:ref:refs/heads/main.

resource "aws_iam_role" "basrashop_deploy" {
  name = "basrashop-deploy"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
        }
        Action = "sts:AssumeRoleWithWebIdentity"
        Condition = {
          StringEquals = {
            "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          }
        }
      }
    ]
  })
}
