// 身份闸的首屏档位：本地有令牌就先按「待确认」（pending）画，没有就按「没有会话」（out）画。
// 不这么写的话，带令牌回来的人会先看见上传表单、再被送去身份页 —— 闪一下比等一会儿难受。
// 这里只读 localStorage，不判有效性（那要问后端，见 app.js 的 refreshSession）。
// （从 index.html 内联脚本逐字搬出；键名与 app.js 的 SESSION_KEY 口径保持一致。）
(function () {
  var state = "out";
  try {
    var obj = JSON.parse(localStorage.getItem("sukisu-session") || "null");
    var token = obj && typeof obj.token === "string" ? obj.token : "";
    var expiresAt = obj ? Number(obj.expiresAt) || 0 : 0;
    if (/^[0-9a-f]{64}$/.test(token) && !(expiresAt && expiresAt <= Date.now())) state = "pending";
  } catch (e) {
    state = "out";
  }
  document.documentElement.setAttribute("data-auth", state);
})();
