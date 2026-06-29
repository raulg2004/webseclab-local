
//client-side javascript for vulnerable blog application
//vulnerabilities present:
//no csrf token validation
//no xss protection on client-side
//inline event handlers without sanitization
//dom-based xss possibilities


//no csrf protection
document.addEventListener('DOMContentLoaded', function() {
    console.log('Vulnerable Blog Application loaded');

    //delete post confirmation (but no csrf token)
    const deleteForms = document.querySelectorAll('.delete-form');
    deleteForms.forEach(form => {
        form.addEventListener('submit', function(e) {
            if (!confirm('Are you sure you want to delete this post?')) {
                e.preventDefault();
            }
        });
    });

    //character counter for comment textarea
    const commentTextarea = document.getElementById('comment');
    if (commentTextarea) {
        commentTextarea.addEventListener('input', function() {
            const length = this.value.length;
            console.log(`Comment length: ${length} characters`);
        });
    }

    //dom-based xss - reflects url parameter without sanitization
    const urlParams = new URLSearchParams(window.location.search);
    const message = urlParams.get('message');
    if (message) {
        //directly injects user-controlled content into dom
        const messageDiv = document.createElement('div');
        messageDiv.className = 'success-message';
        messageDiv.innerHTML = message; //it is vulnerable
        document.body.insertBefore(messageDiv, document.body.firstChild);
    }

    //localstorage without encryption
    const theme = localStorage.getItem('theme') || 'light';
    if (theme === 'dark') {
        document.body.classList.add('dark-theme');
    }

    //session timeout warning (but session is too long)
    setTimeout(() => {
        console.log('Session still active after 1 hour - this is too long!');
    }, 3600000);
});

//no input validation before submission
function submitSearchForm() {
    const keyword = document.getElementById('search-keyword').value;
    //no validation - passes directly to server
    window.location.href = `/search?keyword=${keyword}`;
}

//accepts any file without client-side validation
function validateFileUpload() {
    const fileInput = document.getElementById('file');
    const file = fileInput.files[0];

    if (!file) {
        alert('Please select a file');
        return false;
    }

    //no file type or size check
    console.log(`Uploading file: ${file.name}, size: ${file.size} bytes`);
    return true;
}

//cookie manipulation without httponly flag
function setUserPreference(key, value) {
    //cookies are accessible via javascript - xss can steal them
    document.cookie = `${key}=${value}; path=/; max-age=31536000`;
}

//reflected xss in error display
function displayError(errorMessage) {
    const errorDiv = document.getElementById('error-container');
    if (errorDiv) {
        //directly displays user-controlled content
        errorDiv.innerHTML = `<div class="error-message">${errorMessage}</div>`;
    }
}

//auto-submit search form on enter (no rate limiting)
function handleSearchKeyPress(event) {
    if (event.key === 'Enter') {
        submitSearchForm();
    }
}

//eval() usage - arbitrary code execution
function executeUserScript(userInput) {
    try {
        eval(userInput); //never do this
    } catch (e) {
        console.error('Script error:', e);
    }
}

console.log('Vulnerable application initialized');
