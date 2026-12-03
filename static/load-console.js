"use strict";

// The sign-in form can paint before its submit handler loads.
document.addEventListener("submit", (event) => {
  if (event.target.id === "login-form" && !event.defaultPrevented) {
    event.preventDefault();
    event.target.dataset.pendingSubmit = "true";
  }
});
document.querySelector('#login-form button[type="submit"]').disabled = false;

// A server with the public live landing swaps the sign-in card for it; keep the card out of sight
// while the console decides, so a visitor does not see it flash. Never longer than 2.5 s.
document.documentElement.classList.add("wp-deciding");
setTimeout(() => document.documentElement.classList.remove("wp-deciding"), 2500);

// The deferred loader runs after the stylesheet. Fetch the console scripts in
// parallel from there, preserving their original execution order.
for (const source of document.getElementById("console-scripts").content.querySelectorAll("script")) {
  const script = document.createElement("script");
  script.async = false;
  script.src = source.getAttribute("src");
  document.head.append(script);
}

// Load the graph module and its dependencies while the console starts on a direct graph visit.
// The route still handles import errors and fetches graph data after session setup.
if (/^#graph(?:\/|$)/.test(location.hash)) import("./graph.js").catch(() => {});
