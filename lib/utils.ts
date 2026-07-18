import { clsx, type ClassValue } from "clsx"
import { twMerge } from "tailwind-merge"

// Merge Tailwind classes with conditional logic, resolving conflicts so the
// last-wins class actually wins (e.g. cn("px-2", condition && "px-4")).
export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs))
}
