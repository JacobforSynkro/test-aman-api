<?php
// Enable error reporting for debugging
error_reporting(E_ALL);
ini_set('display_errors', 1);

require_once '../config/database.php';

header("Access-Control-Allow-Origin: *");
header("Content-Type: application/json; charset=UTF-8");
header("Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS");
header("Access-Control-Allow-Headers: Content-Type, Access-Control-Allow-Headers, Authorization, X-Requested-With, X-API-Key");

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit();
}

$method = $_SERVER['REQUEST_METHOD'];
$request_uri = $_SERVER['REQUEST_URI'];

// FIXED: Better path parsing
$script_name = dirname($_SERVER['SCRIPT_NAME']);
$request_path = parse_url($request_uri, PHP_URL_PATH);
$endpoint = str_replace($script_name, '', $request_path);
$endpoint = str_replace('/index.php', '', $endpoint);
$endpoint = trim($endpoint, '/');
$endpoint_parts = $endpoint ? explode('/', $endpoint) : [''];

$data = json_decode(file_get_contents("php://input"), true);

$database = new Database();
$db = $database->getConnection();

// Root endpoint - API info
if (empty($endpoint) || $endpoint === '') {
    sendResponse(200, true, "Aman Reservation API", [
        "version" => "1.0",
        "authentication" => "API Key required in X-API-Key header for all endpoints except /auth and root",
        "endpoints" => [
            "POST /auth/register - Register new user (returns API key)",
            "POST /auth/login - Login user (returns API key)",
            "POST /auth/refresh-key - Refresh API key",
            "GET /passport/{user_id} - Get passport info",
            "POST /passport - Save passport info",
            "PUT /passport/{user_id} - Update passport info",
            "GET /emergency-contact/{user_id} - Get emergency contacts",
            "POST /emergency-contact - Save emergency contact",
            "PUT /emergency-contact/{contact_id} - Update emergency contact",
            "GET /medical/{user_id} - Get medical info",
            "POST /medical - Save medical info",
            "PUT /medical/{user_id} - Update medical info",
            "GET /air-travel/{user_id} - Get air travel info",
            "POST /air-travel - Save air travel info",
            "PUT /air-travel/{user_id} - Update air travel info",
            "GET /preferences/{user_id} - Get preferences",
            "POST /preferences - Save preferences",
            "PUT /preferences/{user_id} - Update preferences",
            "GET /reservations/user/{user_id} - Get user reservations",
            "POST /reservations - Create reservation"
        ]
    ]);
}

// API Key validation (skip for auth endpoints and root)
if (!in_array($endpoint_parts[0], ['auth', '']) && $endpoint !== '') {
    $user_id = validateApiKey($db);
    // Add user_id to data for authenticated requests
    if ($user_id && !isset($data['user_id'])) {
        $data['user_id'] = $user_id;
    }
}

try {
    switch($endpoint_parts[0]) {
        case 'auth':
            handleAuth($db, $method, $endpoint_parts, $data);
            break;
        case 'users':
            handleUsers($db, $method, $endpoint_parts, $data);
            break;
        case 'reservations':
            handleReservations($db, $method, $endpoint_parts, $data);
            break;
        case 'passport':
            handlePassport($db, $method, $endpoint_parts, $data);
            break;
        case 'emergency-contact':
            handleEmergencyContact($db, $method, $endpoint_parts, $data);
            break;
        case 'medical':
            handleMedical($db, $method, $endpoint_parts, $data);
            break;
        case 'air-travel':
            handleAirTravel($db, $method, $endpoint_parts, $data);
            break;
        case 'preferences':
            handlePreferences($db, $method, $endpoint_parts, $data);
            break;
        case 'profile':
            handleProfile($db, $method, $endpoint_parts, $data);
            break;
        default:
            sendResponse(404, false, "Endpoint not found", [
                "requested" => $endpoint,
                "parts" => $endpoint_parts,
                "available" => ["auth", "users", "reservations", "passport", "emergency-contact", "medical", "air-travel", "preferences", "profile"]
            ]);
    }
} catch(Exception $e) {
    sendResponse(500, false, "Server error: " . $e->getMessage());
}

function sendResponse($code, $success, $message, $data = null) {
    http_response_code($code);
    $response = ["success" => $success, "message" => $message];
    if ($data !== null) $response["data"] = $data;
    echo json_encode($response);
    exit();
}

// ===================================================================
// API Key Validation
// ===================================================================
function validateApiKey($db) {
    $headers = getallheaders();
    $api_key = $headers['X-API-Key'] ?? $headers['x-api-key'] ?? null;
    
    if (!$api_key) {
        sendResponse(401, false, "API key required in X-API-Key header");
    }
    
    $stmt = $db->prepare("SELECT user_id FROM users WHERE api_key = ? AND account_status = 'active'");
    $stmt->execute([$api_key]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);
    
    if (!$user) {
        sendResponse(401, false, "Invalid or expired API key");
    }
    
    return $user['user_id'];
}

// ===================================================================
// API Key Generation
// ===================================================================
function generateApiKey() {
    return 'aman_' . bin2hex(random_bytes(32));
}

// ===================================================================
// Authentication
// ===================================================================
function handleAuth($db, $method, $parts, $data) {
    if ($method === 'POST' && isset($parts[1])) {
        if ($parts[1] === 'register') {
            if (!isset($data['email']) || !isset($data['password'])) {
                sendResponse(400, false, "Email and password required");
            }
            
            $stmt = $db->prepare("SELECT user_id FROM users WHERE email = ?");
            $stmt->execute([$data['email']]);
            if ($stmt->fetch()) sendResponse(409, false, "Email already exists");
            
            $password_hash = password_hash($data['password'], PASSWORD_DEFAULT);
            $api_key = generateApiKey();
            
            $stmt = $db->prepare("INSERT INTO users (email, password_hash, api_key) VALUES (?, ?, ?)");
            
            if ($stmt->execute([$data['email'], $password_hash, $api_key])) {
                $user_id = $db->lastInsertId();
                sendResponse(201, true, "User registered successfully", [
                    "user_id" => $user_id,
                    "api_key" => $api_key,
                    "message" => "Save this API key for future requests. Use it in X-API-Key header."
                ]);
            }
            sendResponse(500, false, "Registration failed");
            
        } elseif ($parts[1] === 'login') {
            if (!isset($data['email']) || !isset($data['password'])) {
                sendResponse(400, false, "Email and password required");
            }
            
            $stmt = $db->prepare("SELECT user_id, password_hash, api_key FROM users WHERE email = ? AND account_status = 'active'");
            $stmt->execute([$data['email']]);
            $user = $stmt->fetch(PDO::FETCH_ASSOC);
            
            if ($user && password_verify($data['password'], $user['password_hash'])) {
                // Generate new API key on login
                $new_api_key = generateApiKey();
                $stmt = $db->prepare("UPDATE users SET last_login = NOW(), api_key = ? WHERE user_id = ?");
                $stmt->execute([$new_api_key, $user['user_id']]);
                
                sendResponse(200, true, "Login successful", [
                    "user_id" => $user['user_id'],
                    "api_key" => $new_api_key,
                    "message" => "Use this API key in X-API-Key header for authenticated requests"
                ]);
            }
            sendResponse(401, false, "Invalid credentials");
            
        } elseif ($parts[1] === 'refresh-key') {
            // Validate current API key first
            $user_id = validateApiKey($db);
            
            $new_api_key = generateApiKey();
            $stmt = $db->prepare("UPDATE users SET api_key = ? WHERE user_id = ?");
            
            if ($stmt->execute([$new_api_key, $user_id])) {
                sendResponse(200, true, "API key refreshed", [
                    "user_id" => $user_id,
                    "new_api_key" => $new_api_key,
                    "message" => "Old API key is now invalid. Use the new key in X-API-Key header."
                ]);
            }
            sendResponse(500, false, "Failed to refresh API key");
        }
    }
    sendResponse(404, false, "Invalid auth endpoint");
}

// ===================================================================
// Passport (Step 1)
// ===================================================================
function handlePassport($db, $method, $parts, $data) {
    if ($method === 'GET' && isset($parts[1])) {
        $stmt = $db->prepare("SELECT * FROM passport_info WHERE user_id = ?");
        $stmt->execute([$parts[1]]);
        sendResponse(200, true, "Passport info retrieved", $stmt->fetch(PDO::FETCH_ASSOC) ?: []);
    } elseif ($method === 'POST') {
        $stmt = $db->prepare("
            INSERT INTO passport_info 
            (user_id, first_name, last_name, nationality, gender, date_of_birth, country_of_birth, 
             passport_number, date_of_issue, date_of_expiration, place_of_issue) 
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ");
        if ($stmt->execute([
            $data['user_id'], $data['first_name'], $data['last_name'],
            $data['nationality'] ?? null, $data['gender'] ?? null, $data['date_of_birth'] ?? null,
            $data['country_of_birth'] ?? null, $data['passport_number'] ?? null,
            $data['date_of_issue'] ?? null, $data['date_of_expiration'] ?? null, $data['place_of_issue'] ?? null
        ])) {
            sendResponse(201, true, "Passport info saved", ["passport_id" => $db->lastInsertId()]);
        }
        sendResponse(500, false, "Failed to save passport info");
    } elseif ($method === 'PUT' && isset($parts[1])) {
        $stmt = $db->prepare("
            UPDATE passport_info 
            SET first_name = ?, last_name = ?, nationality = ?, gender = ?, date_of_birth = ?, 
                country_of_birth = ?, passport_number = ?, date_of_issue = ?, date_of_expiration = ?, place_of_issue = ?
            WHERE user_id = ?
        ");
        if ($stmt->execute([
            $data['first_name'], $data['last_name'], $data['nationality'] ?? null,
            $data['gender'] ?? null, $data['date_of_birth'] ?? null, $data['country_of_birth'] ?? null,
            $data['passport_number'] ?? null, $data['date_of_issue'] ?? null,
            $data['date_of_expiration'] ?? null, $data['place_of_issue'] ?? null, $parts[1]
        ])) {
            sendResponse(200, true, "Passport info updated");
        }
        sendResponse(500, false, "Failed to update passport info");
    }
    sendResponse(404, false, "Invalid endpoint");
}

// ===================================================================
// Emergency Contact (Step 2)
// ===================================================================
function handleEmergencyContact($db, $method, $parts, $data) {
    if ($method === 'GET' && isset($parts[1])) {
        $stmt = $db->prepare("SELECT * FROM emergency_contacts WHERE user_id = ?");
        $stmt->execute([$parts[1]]);
        sendResponse(200, true, "Emergency contacts retrieved", $stmt->fetchAll(PDO::FETCH_ASSOC));
    } elseif ($method === 'POST') {
        $stmt = $db->prepare("
            INSERT INTO emergency_contacts 
            (user_id, first_name, last_name, relationship, phone_number, email, 
             street_address, city, country, postal_code) 
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ");
        if ($stmt->execute([
            $data['user_id'], $data['first_name'], $data['last_name'],
            $data['relationship'] ?? null, $data['phone_number'] ?? null, $data['email'] ?? null,
            $data['street_address'] ?? null, $data['city'] ?? null,
            $data['country'] ?? null, $data['postal_code'] ?? null
        ])) {
            sendResponse(201, true, "Emergency contact saved", ["contact_id" => $db->lastInsertId()]);
        }
        sendResponse(500, false, "Failed to save emergency contact");
    } elseif ($method === 'PUT' && isset($parts[1])) {
        $stmt = $db->prepare("
            UPDATE emergency_contacts 
            SET first_name = ?, last_name = ?, relationship = ?, phone_number = ?, email = ?,
                street_address = ?, city = ?, country = ?, postal_code = ?
            WHERE contact_id = ?
        ");
        if ($stmt->execute([
            $data['first_name'], $data['last_name'], $data['relationship'] ?? null,
            $data['phone_number'] ?? null, $data['email'] ?? null, $data['street_address'] ?? null,
            $data['city'] ?? null, $data['country'] ?? null, $data['postal_code'] ?? null, $parts[1]
        ])) {
            sendResponse(200, true, "Emergency contact updated");
        }
        sendResponse(500, false, "Failed to update emergency contact");
    }
    sendResponse(404, false, "Invalid endpoint");
}

// ===================================================================
// Medical (Step 3)
// ===================================================================
function handleMedical($db, $method, $parts, $data) {
    if ($method === 'GET' && isset($parts[1])) {
        $stmt = $db->prepare("SELECT * FROM medical_info WHERE user_id = ?");
        $stmt->execute([$parts[1]]);
        sendResponse(200, true, "Medical info retrieved", $stmt->fetch(PDO::FETCH_ASSOC) ?: []);
    } elseif ($method === 'POST') {
        $stmt = $db->prepare("
            INSERT INTO medical_info 
            (user_id, blood_type, requires_mobility_assistance, allergies, medications, medical_conditions,
             dietary_vegetarian, dietary_vegan, dietary_gluten_free, dietary_dairy_free,
             dietary_nut_allergies, dietary_shellfish_allergies, dietary_kosher, dietary_halal,
             dietary_low_sodium, dietary_diabetic, doctor_name, doctor_phone,
             insurance_provider, insurance_policy_number) 
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ");
        if ($stmt->execute([
            $data['user_id'], $data['blood_type'] ?? null,
            $data['requires_mobility_assistance'] ?? false,
            $data['allergies'] ?? null, $data['medications'] ?? null, $data['medical_conditions'] ?? null,
            $data['dietary_vegetarian'] ?? false, $data['dietary_vegan'] ?? false,
            $data['dietary_gluten_free'] ?? false, $data['dietary_dairy_free'] ?? false,
            $data['dietary_nut_allergies'] ?? false, $data['dietary_shellfish_allergies'] ?? false,
            $data['dietary_kosher'] ?? false, $data['dietary_halal'] ?? false,
            $data['dietary_low_sodium'] ?? false, $data['dietary_diabetic'] ?? false,
            $data['doctor_name'] ?? null, $data['doctor_phone'] ?? null,
            $data['insurance_provider'] ?? null, $data['insurance_policy_number'] ?? null
        ])) {
            sendResponse(201, true, "Medical info saved", ["medical_id" => $db->lastInsertId()]);
        }
        sendResponse(500, false, "Failed to save medical info");
    } elseif ($method === 'PUT' && isset($parts[1])) {
        $stmt = $db->prepare("
            UPDATE medical_info 
            SET blood_type = ?, requires_mobility_assistance = ?, allergies = ?, medications = ?, medical_conditions = ?,
                dietary_vegetarian = ?, dietary_vegan = ?, dietary_gluten_free = ?, dietary_dairy_free = ?,
                dietary_nut_allergies = ?, dietary_shellfish_allergies = ?, dietary_kosher = ?, dietary_halal = ?,
                dietary_low_sodium = ?, dietary_diabetic = ?, doctor_name = ?, doctor_phone = ?,
                insurance_provider = ?, insurance_policy_number = ?
            WHERE user_id = ?
        ");
        if ($stmt->execute([
            $data['blood_type'] ?? null, $data['requires_mobility_assistance'] ?? false,
            $data['allergies'] ?? null, $data['medications'] ?? null, $data['medical_conditions'] ?? null,
            $data['dietary_vegetarian'] ?? false, $data['dietary_vegan'] ?? false,
            $data['dietary_gluten_free'] ?? false, $data['dietary_dairy_free'] ?? false,
            $data['dietary_nut_allergies'] ?? false, $data['dietary_shellfish_allergies'] ?? false,
            $data['dietary_kosher'] ?? false, $data['dietary_halal'] ?? false,
            $data['dietary_low_sodium'] ?? false, $data['dietary_diabetic'] ?? false,
            $data['doctor_name'] ?? null, $data['doctor_phone'] ?? null,
            $data['insurance_provider'] ?? null, $data['insurance_policy_number'] ?? null, $parts[1]
        ])) {
            sendResponse(200, true, "Medical info updated");
        }
        sendResponse(500, false, "Failed to update medical info");
    }
    sendResponse(404, false, "Invalid endpoint");
}

// ===================================================================
// Air Travel (Step 4)
// ===================================================================
function handleAirTravel($db, $method, $parts, $data) {
    if ($method === 'GET' && isset($parts[1])) {
        $stmt = $db->prepare("SELECT * FROM air_travel_info WHERE user_id = ?");
        $stmt->execute([$parts[1]]);
        sendResponse(200, true, "Air travel info retrieved", $stmt->fetch(PDO::FETCH_ASSOC) ?: []);
    } elseif ($method === 'POST') {
        $stmt = $db->prepare("
            INSERT INTO air_travel_info 
            (user_id, reservation_id, air_travel_not_required, arrival_record_locator, arrival_departure_date,
             arrival_airline, arrival_flight_number, arrival_departure_airport, arrival_arrival_airport,
             departure_record_locator, departure_departure_date, departure_airline, departure_flight_number,
             departure_departure_airport, departure_arrival_airport, preferred_airline, travel_class,
             seat_preference, meal_preference, frequent_flyer_number, preferred_departure_airport,
             preferred_arrival_airport, preferred_departure_time, preferred_return_time,
             special_assistance_wheelchair, special_assistance_priority_boarding, special_assistance_extra_legroom,
             special_assistance_oxygen_tank, special_assistance_guide_dog, special_assistance_visual,
             special_assistance_unaccompanied_minor, special_assistance_medical_equipment,
             special_assistance_hearing, special_assistance_infant_care, baggage_preferences) 
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ");
        if ($stmt->execute([
            $data['user_id'], $data['reservation_id'] ?? null, $data['air_travel_not_required'] ?? false,
            $data['arrival_record_locator'] ?? null, $data['arrival_departure_date'] ?? null,
            $data['arrival_airline'] ?? null, $data['arrival_flight_number'] ?? null,
            $data['arrival_departure_airport'] ?? null, $data['arrival_arrival_airport'] ?? null,
            $data['departure_record_locator'] ?? null, $data['departure_departure_date'] ?? null,
            $data['departure_airline'] ?? null, $data['departure_flight_number'] ?? null,
            $data['departure_departure_airport'] ?? null, $data['departure_arrival_airport'] ?? null,
            $data['preferred_airline'] ?? null, $data['travel_class'] ?? null,
            $data['seat_preference'] ?? null, $data['meal_preference'] ?? null, $data['frequent_flyer_number'] ?? null,
            $data['preferred_departure_airport'] ?? null, $data['preferred_arrival_airport'] ?? null,
            $data['preferred_departure_time'] ?? null, $data['preferred_return_time'] ?? null,
            $data['special_assistance_wheelchair'] ?? false, $data['special_assistance_priority_boarding'] ?? false,
            $data['special_assistance_extra_legroom'] ?? false, $data['special_assistance_oxygen_tank'] ?? false,
            $data['special_assistance_guide_dog'] ?? false, $data['special_assistance_visual'] ?? false,
            $data['special_assistance_unaccompanied_minor'] ?? false, $data['special_assistance_medical_equipment'] ?? false,
            $data['special_assistance_hearing'] ?? false, $data['special_assistance_infant_care'] ?? false,
            $data['baggage_preferences'] ?? null
        ])) {
            sendResponse(201, true, "Air travel info saved", ["travel_id" => $db->lastInsertId()]);
        }
        sendResponse(500, false, "Failed to save air travel info");
    } elseif ($method === 'PUT' && isset($parts[1])) {
        $stmt = $db->prepare("
            UPDATE air_travel_info 
            SET air_travel_not_required = ?, arrival_record_locator = ?, arrival_departure_date = ?,
                arrival_airline = ?, arrival_flight_number = ?, arrival_departure_airport = ?, arrival_arrival_airport = ?,
                departure_record_locator = ?, departure_departure_date = ?, departure_airline = ?, departure_flight_number = ?,
                departure_departure_airport = ?, departure_arrival_airport = ?, preferred_airline = ?, travel_class = ?,
                seat_preference = ?, meal_preference = ?, frequent_flyer_number = ?, preferred_departure_airport = ?,
                preferred_arrival_airport = ?, preferred_departure_time = ?, preferred_return_time = ?,
                special_assistance_wheelchair = ?, special_assistance_priority_boarding = ?, special_assistance_extra_legroom = ?,
                special_assistance_oxygen_tank = ?, special_assistance_guide_dog = ?, special_assistance_visual = ?,
                special_assistance_unaccompanied_minor = ?, special_assistance_medical_equipment = ?,
                special_assistance_hearing = ?, special_assistance_infant_care = ?, baggage_preferences = ?
            WHERE user_id = ?
        ");
        if ($stmt->execute([
            $data['air_travel_not_required'] ?? false, $data['arrival_record_locator'] ?? null,
            $data['arrival_departure_date'] ?? null, $data['arrival_airline'] ?? null, $data['arrival_flight_number'] ?? null,
            $data['arrival_departure_airport'] ?? null, $data['arrival_arrival_airport'] ?? null,
            $data['departure_record_locator'] ?? null, $data['departure_departure_date'] ?? null,
            $data['departure_airline'] ?? null, $data['departure_flight_number'] ?? null,
            $data['departure_departure_airport'] ?? null, $data['departure_arrival_airport'] ?? null,
            $data['preferred_airline'] ?? null, $data['travel_class'] ?? null, $data['seat_preference'] ?? null,
            $data['meal_preference'] ?? null, $data['frequent_flyer_number'] ?? null,
            $data['preferred_departure_airport'] ?? null, $data['preferred_arrival_airport'] ?? null,
            $data['preferred_departure_time'] ?? null, $data['preferred_return_time'] ?? null,
            $data['special_assistance_wheelchair'] ?? false, $data['special_assistance_priority_boarding'] ?? false,
            $data['special_assistance_extra_legroom'] ?? false, $data['special_assistance_oxygen_tank'] ?? false,
            $data['special_assistance_guide_dog'] ?? false, $data['special_assistance_visual'] ?? false,
            $data['special_assistance_unaccompanied_minor'] ?? false, $data['special_assistance_medical_equipment'] ?? false,
            $data['special_assistance_hearing'] ?? false, $data['special_assistance_infant_care'] ?? false,
            $data['baggage_preferences'] ?? null, $parts[1]
        ])) {
            sendResponse(200, true, "Air travel info updated");
        }
        sendResponse(500, false, "Failed to update air travel info");
    }
    sendResponse(404, false, "Invalid endpoint");
}

// ===================================================================
// Preferences (Step 5)
// ===================================================================
function handlePreferences($db, $method, $parts, $data) {
    if ($method === 'GET' && isset($parts[1])) {
        $stmt = $db->prepare("SELECT * FROM preferences WHERE user_id = ?");
        $stmt->execute([$parts[1]]);
        sendResponse(200, true, "Preferences retrieved", $stmt->fetch(PDO::FETCH_ASSOC) ?: []);
    } elseif ($method === 'POST' || ($method === 'PUT' && isset($parts[1]))) {
        $fields = [
            'preferred_room_type', 'bed_preference', 'floor_preference', 'view_preference',
            'amenity_private_butler', 'amenity_daily_spa_treatment', 'amenity_private_beach_access',
            'amenity_yacht_charter', 'amenity_personal_chef', 'amenity_fitness_trainer',
            'amenity_golf_concierge', 'amenity_wine_sommelier', 'amenity_photography_service',
            'amenity_private_transportation', 'dining_in_room', 'dining_private_beach',
            'dining_chefs_table', 'dining_wine_pairing', 'dining_cooking_classes',
            'dining_local_cuisine_tours', 'dining_vegetarian_options', 'dining_vegan_options',
            'dining_raw_food_options', 'dining_molecular_gastronomy', 'activity_scuba_diving',
            'activity_snorkeling', 'activity_deep_sea_fishing', 'activity_sailing', 'activity_kayaking',
            'activity_spa_treatments', 'activity_yoga_classes', 'activity_meditation_sessions',
            'activity_cultural_tours', 'activity_photography_workshops', 'activity_art_classes',
            'activity_wine_tasting', 'activity_cooking_classes', 'activity_nature_walks',
            'activity_stargazing', 'preferred_communication_method', 'language_preference',
            'privacy_minimal_staff_interaction', 'privacy_no_photography', 'privacy_private_dining_only',
            'privacy_exclusive_beach_access', 'privacy_no_marketing_communications',
            'privacy_confidential_guest_registry', 'service_proactive', 'service_on_request_only',
            'service_surprise_amenities', 'service_scheduled_checkins', 'service_immediate_response',
            'service_eco_friendly_options', 'special_occasion', 'additional_requests'
        ];
        
        $placeholders = implode(', ', array_fill(0, count($fields), '?'));
        $updates = implode(', ', array_map(fn($f) => "$f = ?", $fields));
        
        if ($method === 'POST') {
            $sql = "INSERT INTO preferences (user_id, " . implode(', ', $fields) . ") VALUES (?, $placeholders)";
            $params = [$data['user_id']];
        } else {
            $sql = "UPDATE preferences SET $updates WHERE user_id = ?";
            $params = [];
        }
        
        foreach ($fields as $field) {
            $params[] = $data[$field] ?? null;
        }
        
        if ($method === 'PUT') $params[] = $parts[1];
        
        $stmt = $db->prepare($sql);
        if ($stmt->execute($params)) {
            sendResponse($method === 'POST' ? 201 : 200, true, "Preferences saved");
        }
        sendResponse(500, false, "Failed to save preferences");
    }
    sendResponse(404, false, "Invalid endpoint");
}

// ===================================================================
// Reservations
// ===================================================================
function handleReservations($db, $method, $parts, $data) {
    if ($method === 'GET') {
        if (isset($parts[1]) && $parts[1] === 'user' && isset($parts[2])) {
            $stmt = $db->prepare("SELECT * FROM reservations WHERE user_id = ? ORDER BY created_at DESC");
            $stmt->execute([$parts[2]]);
            sendResponse(200, true, "Reservations retrieved", $stmt->fetchAll(PDO::FETCH_ASSOC));
        } elseif (isset($parts[1])) {
            $stmt = $db->prepare("SELECT * FROM reservations WHERE reservation_id = ?");
            $stmt->execute([$parts[1]]);
            $reservation = $stmt->fetch(PDO::FETCH_ASSOC);
            sendResponse(200, true, "Reservation found", $reservation ?: []);
        }
    } elseif ($method === 'POST') {
        $reservation_number = 'AMAN' . date('Y') . str_pad(rand(1, 9999), 4, '0', STR_PAD_LEFT);
        $stmt = $db->prepare("
            INSERT INTO reservations 
            (user_id, reservation_number, check_in_date, check_out_date, status, total_amount, special_requests) 
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ");
        if ($stmt->execute([
            $data['user_id'], $reservation_number, $data['check_in_date'],
            $data['check_out_date'], $data['status'] ?? 'pending',
            $data['total_amount'] ?? 0, $data['special_requests'] ?? null
        ])) {
            sendResponse(201, true, "Reservation created", [
                "reservation_id" => $db->lastInsertId(),
                "reservation_number" => $reservation_number
            ]);
        }
        sendResponse(500, false, "Failed to create reservation");
    }
    sendResponse(404, false, "Invalid endpoint");
}

function handleUsers($db, $method, $parts, $data) {
    if ($method === 'GET' && isset($parts[1])) {
        $stmt = $db->prepare("SELECT user_id, email, created_at, account_status FROM users WHERE user_id = ?");
        $stmt->execute([$parts[1]]);
        $user = $stmt->fetch(PDO::FETCH_ASSOC);
        sendResponse(200, true, "User found", $user ?: []);
    }
    sendResponse(404, false, "Invalid endpoint");
}

function handleProfile($db, $method, $parts, $data) {
    if ($method === 'GET' && isset($parts[1])) {
        $stmt = $db->prepare("SELECT * FROM guest_profiles WHERE user_id = ?");
        $stmt->execute([$parts[1]]);
        sendResponse(200, true, "Profile retrieved", $stmt->fetch(PDO::FETCH_ASSOC) ?: []);
    }
    sendResponse(404, false, "Invalid endpoint");
}
?>