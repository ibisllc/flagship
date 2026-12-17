// Example data for the helpdesk caller page's screenshots and demo.
const org = { name: "Acme Assurance", bio: "Motor and home insurance in Douala. We answer in French and English." };
const deck = [
  { id: "cover", layout: "cover", title: "Insurance that answers", body: "Talk to a person in Douala, in French or English." },
  { id: "steps", layout: "list", title: "After an accident", bullets: ["Make sure everyone is safe", "Photograph the damage", "Tell us here, on this call"] },
  { id: "claim", layout: "form", title: "Your claim", fields: [
    { id: "name", label: "Full name", kind: "text" },
    { id: "phone", label: "Phone number", kind: "phone" },
    { id: "policy", label: "Policy number", kind: "text" },
    { id: "consent", label: "I agree that Acme may text me", kind: "consent" },
  ] },
  { id: "bye", layout: "closing", title: "Thank you", body: "Your claim is noted. You can close this page when the call ends." },
];
export const EXAMPLE = { org, deck, open: true, agent: "Brice", seconds: 154, cameraOn: false };
