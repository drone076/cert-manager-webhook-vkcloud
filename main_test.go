package main

import "testing"

func TestRelativeRecordName(t *testing.T) {
	tests := []struct {
		name    string
		fqdn    string
		zone    string
		want    string
		wantErr bool
	}{
		{
			name: "trailing dots",
			fqdn: "_acme-challenge.example.com.",
			zone: "example.com.",
			want: "_acme-challenge",
		},
		{
			name: "no trailing dots",
			fqdn: "_acme-challenge.example.com",
			zone: "example.com",
			want: "_acme-challenge",
		},
		{
			name: "mixed case",
			fqdn: "_ACME-Challenge.Example.COM.",
			zone: "example.com.",
			want: "_acme-challenge",
		},
		{
			name: "apex record",
			fqdn: "example.com.",
			zone: "example.com.",
			want: "",
		},
		{
			name:    "not a subdomain",
			fqdn:    "_acme-challenge.other.com.",
			zone:    "example.com.",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := relativeRecordName(tt.fqdn, tt.zone)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTXTRecordMatches(t *testing.T) {
	tests := []struct {
		name       string
		recordName string
		content    string
		wantName   string
		key        string
		want       bool
	}{
		{
			name:       "match",
			recordName: "_acme-challenge",
			content:    "abc",
			wantName:   "_acme-challenge",
			key:        "abc",
			want:       true,
		},
		{
			name:       "quoted content",
			recordName: "_acme-challenge",
			content:    `"abc"`,
			wantName:   "_acme-challenge",
			key:        "abc",
			want:       true,
		},
		{
			name:       "case insensitive name",
			recordName: "_ACME-Challenge",
			content:    "abc",
			wantName:   "_acme-challenge",
			key:        "abc",
			want:       true,
		},
		{
			name:       "different name",
			recordName: "_acme-challenge",
			content:    "abc",
			wantName:   "other",
			key:        "abc",
			want:       false,
		},
		{
			name:       "different key",
			recordName: "_acme-challenge",
			content:    "xyz",
			wantName:   "_acme-challenge",
			key:        "abc",
			want:       false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := txtRecordMatches(tt.recordName, tt.content, tt.wantName, tt.key); got != tt.want {
				t.Fatalf("txtRecordMatches() = %v, want %v", got, tt.want)
			}
		})
	}
}
