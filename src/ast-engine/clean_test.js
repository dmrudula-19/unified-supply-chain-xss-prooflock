// Truly clean test with no taint or sinks
// Simple DOM Mock for Node.js execution
if (typeof global.document === 'undefined') {
    global.document = {
        getElementById: (id) => ({
            textContent: '',
            innerHTML: '',
            setAttribute: (attr, val) => {}
        }),
        createElement: (tag) => ({
            setAttribute: (attr, val) => {},
            style: {}
        }),
        write: (content) => {}
    };
    global.window = {
        location: { search: '', hash: '' }
    };
}

const safeMessage = "Welcome user";
document.getElementById("greeting").textContent = safeMessage;