const launch = document.querySelector("#launch");
const wait = document.querySelector("#wait");

async function openModel() {
    launch.remove();
    document.querySelector("#dusk").src = "sky.webp";
    document.querySelector("#reference img").src = "reference.webp";
    try {
        const { start } = await import("./inspect.js");
        await start();
    } catch (error) {
        console.error(error);
        wait.classList.add("error");
        const supported = document.createElement("canvas").getContext("webgl2");
        wait.textContent = supported
            ? "模型载入失败，点击重试"
            : "当前浏览器暂不支持 WebGL 2，可以先看建模短片。";
        if (supported) {
            wait.setAttribute("role", "button");
            wait.tabIndex = 0;
            wait.onclick = () => location.reload();
            wait.onkeydown = (event) => {
                if (event.key === "Enter" || event.key === " ") location.reload();
            };
        }
    }
}

if (window.self === window.top) {
    openModel();
} else {
    launch.hidden = false;
    launch.onclick = openModel;
}
