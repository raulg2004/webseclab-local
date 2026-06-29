//client-side JavaScript for the SECURE blog application

//DOM output uses textContent (never innerHTML) -> no DOM-based XSS
//user input is URL-encoded before being placed in a link
//client-side file validation (type + size) as a first line of defence
//no eval(); no arbitrary code execution
//session cookies stay HttpOnly (set server-side), never touched from JS

document.addEventListener('DOMContentLoaded', function () {
    console.log('Secure Blog Application loaded');

    //delete-post confirmation (the form also carries a CSRF token, checked server-side)
    document.querySelectorAll('.delete-form').forEach(function (form) {
        form.addEventListener('submit', function (e) {
            if (!confirm('Are you sure you want to delete this post?')) {
                e.preventDefault();
            }
        });
    });

    //comment character counter
    var commentTextarea = document.getElementById('comment');
    if (commentTextarea) {
        commentTextarea.addEventListener('input', function () {
            console.log('Comment length: ' + this.value.length + ' characters');
        });
    }

    //SECURE: show ?message= via textContent, so <img src=x onerror=alert(1)> renders as literal text instead of executing - the fix for DOM-based XSS
    var message = new URLSearchParams(window.location.search).get('message');
    if (message) {
        var messageDiv = document.createElement('div');
        messageDiv.className = 'success-message';
        messageDiv.textContent = message; //escaped - no DOM-based XSS
        document.body.insertBefore(messageDiv, document.body.firstChild);
    }

    //non-sensitive UI preference only
    if (localStorage.getItem('theme') === 'dark') {
        document.body.classList.add('dark-theme');
    }
});

//SECURE: encode user input before putting it into a URL
function submitSearchForm() {
    var keyword = document.getElementById('search-keyword').value;
    window.location.href = '/search?keyword=' + encodeURIComponent(keyword);
}

//SECURE: client-side allow-list + size check (defence in depth - the server still re-validates extension, magic bytes and size; the client is never trusted alone)
function validateFileUpload() {
    var fileInput = document.getElementById('file');
    var file = fileInput && fileInput.files[0];
    if (!file) {
        alert('Please select a file');
        return false;
    }
    var allowed = ['.jpg', '.jpeg', '.png', '.gif', '.pdf'];
    var name = file.name.toLowerCase();
    if (!allowed.some(function (ext) { return name.endsWith(ext); })) {
        alert('Only images (.jpg, .png, .gif) and .pdf files are allowed.');
        return false;
    }
    if (file.size > 5 * 1024 * 1024) {
        alert('File is too large (max 5 MB).');
        return false;
    }
    return true;
}

//SECURE: store only non-sensitive preferences. Session cookies are set server-side with HttpOnly + SameSite, so JavaScript can never read or forge them
function setUserPreference(key, value) {
    if (key !== 'theme') return; //refuse to set anything sensitive from JS
    localStorage.setItem(key, value);
}

//SECURE: render an error message as TEXT, never as HTML
function displayError(errorMessage) {
    var errorDiv = document.getElementById('error-container');
    if (errorDiv) {
        errorDiv.textContent = errorMessage; //escaped - no reflected XSS
    }
}

//auto-submit search on Enter
function handleSearchKeyPress(event) {
    if (event.key === 'Enter') {
        submitSearchForm();
    }
}

console.log('Secure application initialized');
