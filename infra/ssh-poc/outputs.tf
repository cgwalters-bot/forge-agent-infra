output "instance_name" {
  value = google_compute_instance.dev.name
}

output "instance_zone" {
  value = google_compute_instance.dev.zone
}

output "ssh_command" {
  description = "SSH via IAP (gcloud delegates auth; no direct network path)."
  value       = "gcloud compute ssh ${google_compute_instance.dev.name} --project=${var.project} --zone=${google_compute_instance.dev.zone} --tunnel-through-iap"
}

output "resolved_image" {
  description = "The concrete image the family resolved to at apply time."
  value       = google_compute_instance.dev.boot_disk[0].initialize_params[0].image
}
