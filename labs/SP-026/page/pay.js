// The one script of the payment page. It takes the spaces out of the card number and notices a typing error before anything is sent.
const form = document.querySelector("form");
const luhn = (digits) => [...digits].reverse().reduce((sum, d, i) => sum + (i % 2 ? [0, 2, 4, 6, 8, 1, 3, 5, 7, 9][d] : +d), 0) % 10 === 0;
form.addEventListener("submit", (event) => {
  const number = form.number.value.replace(/[ -]/g, "");
  if (/^\d{13,19}$/.test(number) && luhn(number)) { form.number.value = number; return; }
  event.preventDefault();
  document.querySelector("#wrong").textContent = "Check the card number. One of its digits is wrong.";
});
