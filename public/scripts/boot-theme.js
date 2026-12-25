// 首屏绘制前就把主题定下来：app.js 是 module（defer），等它再设会先闪一帧深色底。
// 用户手动选过就一直用他选的；没选过则跟随系统，并跟着系统切换。
// （从 index.html 内联脚本逐字搬出；键名与 app.js 的 THEME_KEY 口径保持一致。）
(function () {
  var mode;
  try {
    var saved = localStorage.getItem("panel-theme");
    mode =
      saved === "light" || saved === "dark"
        ? saved
        : window.matchMedia("(prefers-color-scheme: light)").matches
        ? "light"
        : "dark";
  } catch (e) {
    mode = "dark";
  }
  document.documentElement.setAttribute("data-theme", mode);
  document
    .getElementById("theme-color")
    .setAttribute("content", mode === "light" ? "#F5F3EE" : "#0F1218");
})();
