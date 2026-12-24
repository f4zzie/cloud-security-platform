import type { Json } from "../api";

const DATE = new Intl.DateTimeFormat("en-GB", { dateStyle: "medium", timeZone: "UTC" });
const DATE_TIME = new Intl.DateTimeFormat("en-GB", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });

export const date = (value: string | null): string => (value ? DATE.format(new Date(value)) : "-");
export const dateTime = (value: string | null): string => (value ? `${DATE_TIME.format(new Date(value))} UTC` : "-");
export const number = (value: number): string => value.toLocaleString("en-US");
export const words = (value: string): string => value.replaceAll("_", " ").toLowerCase();
export const sentence = (value: string): string => {
  const text = words(value);
  return text.charAt(0).toUpperCase() + text.slice(1);
};
export const plural = (count: number, one: string, many = `${one}s`): string => `${number(count)} ${count === 1 ? one : many}`;

const TYPES: Record<string, string> = {
  "aws.iam.user": "IAM user",
  "aws.iam.role": "IAM role",
  "aws.iam.group": "IAM group",
  "aws.iam.policy": "IAM policy",
  "aws.s3.bucket": "S3 bucket",
  "aws.ec2.instance": "EC2 instance",
  "aws.kms.key": "KMS key",
};
/** "aws.ec2.security_group" becomes "EC2 security group". */
export function assetType(type: string): string {
  if (TYPES[type]) return TYPES[type];
  const [, service = "", ...rest] = type.split(".");
  return `${service.length <= 4 ? service.toUpperCase() : service.charAt(0).toUpperCase() + service.slice(1)} ${words(rest.join(" "))}`.trim();
}

/** The readable end of an ARN or other long id. */
export const shortId = (id: string): string => id.split(/[/:]/).filter(Boolean).at(-1) ?? id;

export function preview(value: Json | undefined): string {
  if (value === undefined || value === null) return "not set";
  return typeof value === "object" ? JSON.stringify(value, null, 2) : String(value);
}
