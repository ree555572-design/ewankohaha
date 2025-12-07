// Header Component JavaScript

document.addEventListener("DOMContentLoaded", function () {
  // DOM Elements
  const searchInput = document.getElementById("searchInput");
  const searchResults = document.getElementById("searchResults");
  const notificationBtn = document.getElementById("notificationBtn");
  const notificationDropdown = document.getElementById("notificationDropdown");
  const notificationList = document.getElementById("notificationList");
  const notificationBadge = document.getElementById("notificationBadge");
  const closeNotifications = document.getElementById("closeNotifications");
  const profileBtn = document.getElementById("profileBtn");
  const profileDropdown = document.getElementById("profileDropdown");

  // State
  let searchTimeout;
  let notificationRefreshInterval;

  // ==================== Search Functionality ====================
  if (searchInput) {
    searchInput.addEventListener("input", function () {
      const query = this.value.trim();

      clearTimeout(searchTimeout);

      if (query.length < 2) {
        searchResults.style.display = "none";
        return;
      }

      // Debounce search (300ms)
      searchTimeout = setTimeout(() => {
        performSearch(query);
      }, 300);
    });

    // Close search results when clicking elsewhere
    document.addEventListener("click", function (e) {
      if (!e.target.closest(".search-container")) {
        searchResults.style.display = "none";
      }
    });
  }

  async function performSearch(query) {
    try {
      const response = await fetch(
        `/api/search-users?q=${encodeURIComponent(query)}`
      );

      if (!response.ok) {
        console.error("Search failed:", response.status);
        return;
      }

      const data = await response.json();

      if (data.results && data.results.length > 0) {
        displaySearchResults(data.results);
      } else {
        displaySearchResults([]);
      }
    } catch (error) {
      console.error("Search error:", error);
    }
  }

  function displaySearchResults(users) {
    searchResults.innerHTML = "";

    if (users.length === 0) {
      searchResults.innerHTML =
        '<div class="search-result-item" style="text-align: center; color: #999;">No users found</div>';
    } else {
      users.forEach((user) => {
        const item = document.createElement("div");
        item.className = "search-result-item";
        item.innerHTML = `
          <div class="search-result-username">@${escapeHtml(
            user.username
          )}</div>
          <div class="search-result-fullname">${escapeHtml(user.fullname)}</div>
        `;
        item.addEventListener("click", () => {
          // Navigate to user profile or open user details
          window.location.href = `/user/${user.id}`;
        });
        searchResults.appendChild(item);
      });
    }

    searchResults.style.display = "block";
  }

  // ==================== Notification Functionality ====================
  if (notificationBtn) {
    notificationBtn.addEventListener("click", function (e) {
      e.stopPropagation();
      const isVisible = notificationDropdown.style.display !== "none";
      notificationDropdown.style.display = isVisible ? "none" : "block";

      if (notificationDropdown.style.display === "block") {
        loadNotifications();
        // Refresh notifications every 30 seconds
        clearInterval(notificationRefreshInterval);
        notificationRefreshInterval = setInterval(loadNotifications, 30000);
      } else {
        clearInterval(notificationRefreshInterval);
      }
    });

    if (closeNotifications) {
      closeNotifications.addEventListener("click", function (e) {
        e.stopPropagation();
        notificationDropdown.style.display = "none";
        clearInterval(notificationRefreshInterval);
      });
    }
  }

  async function loadNotifications() {
    try {
      const response = await fetch("/api/notifications");

      if (!response.ok) {
        console.error("Notifications failed:", response.status);
        return;
      }

      const data = await response.json();

      if (data.notifications && data.notifications.length > 0) {
        displayNotifications(data.notifications);
        updateNotificationBadge(data.notifications.length);
      } else {
        notificationList.innerHTML =
          '<div class="notification-empty">No notifications</div>';
        notificationBadge.style.display = "none";
      }
    } catch (error) {
      console.error("Notification error:", error);
    }
  }

  function displayNotifications(notifications) {
    notificationList.innerHTML = "";

    notifications.forEach((notif) => {
      const item = document.createElement("div");
      item.className = "notification-item-content";

      // Format timestamp
      const date = new Date(notif.timestamp);
      const timeStr = formatTime(date);

      item.innerHTML = `
        <div class="notification-action">${escapeHtml(notif.action)}</div>
        <div class="notification-time">${timeStr}</div>
      `;

      notificationList.appendChild(item);
    });
  }

  function updateNotificationBadge(count) {
    if (count > 0) {
      notificationBadge.textContent = count > 9 ? "9+" : count;
      notificationBadge.style.display = "flex";
    } else {
      notificationBadge.style.display = "none";
    }
  }

  // ==================== Profile Dropdown Functionality ====================
  if (profileBtn) {
    profileBtn.addEventListener("click", function (e) {
      e.stopPropagation();
      const isVisible = profileDropdown.style.display !== "none";
      profileDropdown.style.display = isVisible ? "none" : "block";
    });

    // Load profile picture from session/database
    loadProfilePicture();
  }

  async function loadProfilePicture() {
    try {
      const response = await fetch("/api/profile-picture");

      if (!response.ok) return;

      const data = await response.json();
      const defaultAvatar =
        "data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iNDgiIGhlaWdodD0iNDgiIHZpZXdCb3g9IjAgMCA0OCA0OCIgZmlsbD0ibm9uZSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj4KPGNPCN jmMjQgNDggQzEwLjc0NjEgNDggMCA0Ny4yNTM5IDAgMzJDMCAyNS41NjY1IDAgMTYgMjQgMTZDMzYgMTYgNDggMjUuNTY2NSA0OCAzMkM0OCA0Ny4yNTM5IDM3LjI1MzkgNDggMjQgNDhaIiBmaWxsPSIjRTBFMEUwIi8+CjxjaXJjbGUgY3g9IjI0IiBjeT0iMTYiIHI9IjgiIGZpbGw9IiNFMEUwRTAiLz4KPC9zdmc+";

      if (data.profile_pic) {
        const picPath = `/static/profile_pics/${data.profile_pic}`;
        document.getElementById("headerProfilePic").src = picPath;
        document.getElementById("dropdownProfilePic").src = picPath;
      } else {
        document.getElementById("headerProfilePic").src = defaultAvatar;
        document.getElementById("dropdownProfilePic").src = defaultAvatar;
      }
    } catch (error) {
      console.error("Profile picture load error:", error);
      // Set default avatar on error
      const defaultAvatar =
        "data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iNDgiIGhlaWdodD0iNDgiIHZpZXdCb3g9IjAgMCA0OCA0OCIgZmlsbD0ibm9uZSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj4KPGNPCN jmMjQgNDggQzEwLjc0NjEgNDggMCA0Ny4yNTM5IDAgMzJDMCAyNS41NjY1IDAgMTYgMjQgMTZDMzYgMTYgNDggMjUuNTY2NSA0OCAzMkM0OCA0Ny4yNTM5IDM3LjI1MzkgNDggMjQgNDhaIiBmaWxsPSIjRTBFMEUwIi8+CjxjaXJjbGUgY3g9IjI0IiBjeT0iMTYiIHI9IjgiIGZpbGw9IiNFMEUwRTAiLz4KPC9zdmc+";
      document.getElementById("headerProfilePic").src = defaultAvatar;
      document.getElementById("dropdownProfilePic").src = defaultAvatar;
    }
  }

  // ==================== Close Dropdowns on Outside Click ====================
  document.addEventListener("click", function (e) {
    if (!e.target.closest(".notification-item")) {
      notificationDropdown.style.display = "none";
      clearInterval(notificationRefreshInterval);
    }

    if (!e.target.closest(".user-profile")) {
      profileDropdown.style.display = "none";
    }
  });

  // ==================== Menu Toggle for Mobile ====================
  const menuToggle = document.getElementById("menuToggle");
  if (menuToggle) {
    menuToggle.addEventListener("click", function () {
      const sidebar = document.querySelector(".sidebar");
      if (sidebar) {
        sidebar.classList.toggle("active");
      }
    });
  }

  // ==================== Utility Functions ====================
  function escapeHtml(text) {
    const map = {
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#039;",
    };
    return text.replace(/[&<>"']/g, (m) => map[m]);
  }

  function formatTime(date) {
    const now = new Date();
    const diffMs = now - date;
    const diffMins = Math.floor(diffMs / 60000);
    const diffHours = Math.floor(diffMs / 3600000);
    const diffDays = Math.floor(diffMs / 86400000);

    if (diffMins < 1) return "just now";
    if (diffMins < 60)
      return `${diffMins} minute${diffMins > 1 ? "s" : ""} ago`;
    if (diffHours < 24)
      return `${diffHours} hour${diffHours > 1 ? "s" : ""} ago`;
    if (diffDays < 7) return `${diffDays} day${diffDays > 1 ? "s" : ""} ago`;

    return date.toLocaleDateString();
  }
});
