"use client";

import { useActionState } from "react";
import { SectionHeading } from "@/components/vault/section-heading";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { submitContact, type ContactState } from "@/actions/contact";
import { CONTACT_HONEYPOT_FIELD, CONTACT_MESSAGE_MAX, CONTACT_MESSAGE_MIN } from "@/lib/validations/contact";

const initialState: ContactState = {};

export default function ContactPage() {
  const [state, formAction, pending] = useActionState(submitContact, initialState);

  return (
    <div className="mx-auto max-w-lg px-4 py-16 sm:px-6">
      <SectionHeading eyebrow="Support" title="CONTACT US" description="Questions about an order, listing, or dispute? We're here." className="mb-8" />

      {state.success ? (
        <p role="status" className="border border-acid/30 bg-acid/5 p-5 text-sm text-acid">
          Message sent — the Flex Vault support desk will get back to you within 24 hours.
        </p>
      ) : (
        // Keyed on the returned values so the fields are refilled after an
        // error (React resets the form once the action finishes).
        <form key={JSON.stringify(state.values ?? {})} action={formAction} className="flex flex-col gap-4" noValidate>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="contact-name">Name</Label>
            <Input id="contact-name" name="name" required maxLength={100} autoComplete="name" defaultValue={state.values?.name} />
            {state.errors?.name && <p className="text-xs text-hype">{state.errors.name[0]}</p>}
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="contact-email">Email</Label>
            <Input
              id="contact-email"
              name="email"
              type="email"
              required
              maxLength={254}
              autoComplete="email"
              defaultValue={state.values?.email}
            />
            {state.errors?.email && <p className="text-xs text-hype">{state.errors.email[0]}</p>}
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="contact-message">Message</Label>
            <Textarea
              id="contact-message"
              name="message"
              required
              minLength={CONTACT_MESSAGE_MIN}
              maxLength={CONTACT_MESSAGE_MAX}
              className="min-h-32"
              defaultValue={state.values?.message}
            />
            {state.errors?.message && <p className="text-xs text-hype">{state.errors.message[0]}</p>}
          </div>
          {/* Hidden from people and screen readers; bots that fill every field get caught. */}
          <div aria-hidden="true" className="absolute -left-[9999px] h-px w-px overflow-hidden">
            <label htmlFor={`contact-${CONTACT_HONEYPOT_FIELD}`}>Leave this empty</label>
            <input id={`contact-${CONTACT_HONEYPOT_FIELD}`} name={CONTACT_HONEYPOT_FIELD} type="text" tabIndex={-1} autoComplete="off" />
          </div>
          {state.error && (
            <p role="alert" className="text-sm text-hype">
              {state.error}
            </p>
          )}
          <Button type="submit" size="lg" className="w-fit" disabled={pending}>
            {pending ? "Sending..." : "Send Message"}
          </Button>
        </form>
      )}
    </div>
  );
}
