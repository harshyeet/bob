// Runs before the page paints, so the saved theme never flashes the wrong colours.
try { var t = localStorage.getItem("bob-theme"); if (t) document.documentElement.dataset.theme = t; } catch (e) {}
