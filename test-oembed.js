const axios = require('axios');

async function checkOembed() {
    try {
        // Video with disabled embedding (commonly music videos or specific clips)
        // I'll try to find a known non-embeddable video, but since I don't have one, I will just test the logic.
        const res = await axios.get(`https://www.youtube.com/oembed?url=https://www.youtube.com/watch?v=dQw4w9WgXcQ&format=json`);
        console.log("Success:", res.data.title);
    } catch(e) {
        console.error("Error:", e.response ? e.response.status : e.message);
    }
}
checkOembed();
