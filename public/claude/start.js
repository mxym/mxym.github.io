const launch = document.querySelector("#launch");
const status = document.querySelector("#status");
const message = status.querySelector("span");
const progress = status.querySelector("progress");

async function openModel() {
    launch.hidden = true;
    status.hidden = false;
    if (!window.WebGL2RenderingContext || !window.DecompressionStream) {
        progress.hidden = true;
        message.textContent = "当前浏览器不支持模型预览，请使用新版浏览器。";
        return;
    }
    try {
        const { load } = await import("./viewer.js");
        await load(value => {
            progress.value = value;
            message.textContent = value < 1
                ? "载入模型 " + Math.floor(value * 100) + "%"
                : "准备场景…";
        });
        document.querySelector("#splash").setAttribute("inert", "");
    } catch (error) {
        console.error(error);
        status.hidden = true;
        launch.textContent = "模型加载失败，点击重试";
        launch.onclick = () => location.reload();
        launch.hidden = false;
    }
}

if (window.self === window.top) openModel();
else launch.onclick = openModel;
