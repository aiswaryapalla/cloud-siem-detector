output "alert_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "detector_function" {
  value = aws_lambda_function.detector.function_name
}

output "trail_bucket" {
  value = aws_s3_bucket.trail.id
}
