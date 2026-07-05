from flask import Flask, request, jsonify, send_from_directory, session, redirect
from flask_sqlalchemy import SQLAlchemy
from flask_socketio import SocketIO, emit
from flask_mail import Mail, Message
from flask_bcrypt import Bcrypt
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_caching import Cache
import os
import math
import re
import bleach
import pyotp
import qrcode
import base64
import secrets
import logging
import threading
import sys
import io
from datetime import datetime, timedelta
from werkzeug.utils import secure_filename
from cryptography.fernet import Fernet
from io import BytesIO
from collections import defaultdict
from PIL import Image

# ===== إصلاح ترميز UTF-8 في Windows =====
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8')

# ============================================================
# 1. إعدادات التطبيق الأساسية
# ============================================================
app = Flask(__name__)
app.secret_key = 'super_secret_key_change_me_in_production'
app.config['SESSION_COOKIE_SECURE'] = True
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=2)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
app.config['SEND_FILE_MAX_AGE_DEFAULT'] = 31536000

# ============================================================
# 2. تفعيل الحماية
# ============================================================
bcrypt = Bcrypt(app)
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day", "50 per hour"])
cache = Cache(app, config={'CACHE_TYPE': 'SimpleCache', 'CACHE_DEFAULT_TIMEOUT': 300})

# ============================================================
# 3. إعدادات البريد الإلكتروني
# ============================================================
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'your_email@gmail.com'
app.config['MAIL_PASSWORD'] = 'your_password'
mail = Mail(app)

# ============================================================
# 4. إعدادات رفع الصور وقاعدة البيانات
# ============================================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
db_path = os.path.join(BASE_DIR, 'gomeal.db')
app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{db_path}'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

UPLOAD_FOLDER = os.path.join(BASE_DIR, 'static', 'uploads')
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

db = SQLAlchemy(app)
socketio = SocketIO(app, cors_allowed_origins="*")
# ============================================================
# 5. دوال الأمان المساعدة
# ============================================================
def sanitize_input(text):
    if text is None:
        return ''
    if isinstance(text, str):
        return bleach.clean(text, tags=[], strip=True).strip()
    return text

def is_password_strong(password):
    if len(password) < 8:
        return False, "كلمة المرور يجب أن تكون 8 أحرف على الأقل"
    if not re.search(r"[A-Z]", password):
        return False, "يجب أن تحتوي كلمة المرور على حرف كبير"
    if not re.search(r"[a-z]", password):
        return False, "يجب أن تحتوي كلمة المرور على حرف صغير"
    if not re.search(r"[0-9]", password):
        return False, "يجب أن تحتوي كلمة المرور على رقم"
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        socketio = SocketIO(app, cors_allowed_origins="*", logger=True, engineio_logger=True, async_mode='gevent')

def validate_image(file):
    if not file:
        return False, "لا يوجد ملف"
    if file.filename == '':
        return False, "اسم الملف فارغ"
    if not allowed_file(file.filename):
        return False, "نوع الملف غير مدعوم"
    file.seek(0)
    header = file.read(12)
    file.seek(0)
    if not (header.startswith(b'\xFF\xD8') or header.startswith(b'\x89PNG') or
            header.startswith(b'GIF') or header.startswith(b'RIFF')):
        return False, "الملف ليس صورة صالحة"
    return True, "الملف صالح"

def compress_image(file_path, quality=75):
    try:
        img = Image.open(file_path)
        if img.mode in ('RGBA', 'LA'):
            img = img.convert('RGB')
        img.save(file_path, 'JPEG', quality=quality, optimize=True)
        return True
    except Exception as e:
        print(f"فشل ضغط الصورة: {e}")
        return False

def send_async_email(to, subject, body):
    def send():
        with app.app_context():
            try:
                msg = Message(subject, sender=app.config['MAIL_USERNAME'], recipients=[to])
                msg.body = body
                mail.send(msg)
            except Exception as e:
                print(f"فشل إرسال البريد: {e}")
    threading.Thread(target=send).start()

# ============================================================
# 6. جداول قاعدة البيانات
# ============================================================

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    phone = db.Column(db.String(20), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(20), default='user')
    sam_phone = db.Column(db.String(20), default='')
    email = db.Column(db.String(100), default='')
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    restaurant_name = db.Column(db.String(100), default='')
    restaurant_lat = db.Column(db.Float, default=0.0)
    restaurant_lng = db.Column(db.Float, default=0.0)
    restaurant_address = db.Column(db.String(300), default='')
    restaurant_image = db.Column(db.String(300), default='')
    is_restaurant_active = db.Column(db.Boolean, default=True)

class Category(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), nullable=False)
    icon = db.Column(db.String(100), nullable=False)

class Food(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.String(300))
    price = db.Column(db.Float, nullable=False)
    image = db.Column(db.String(300))
    category_id = db.Column(db.Integer, db.ForeignKey('category.id'), nullable=False)
    seller_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Cart(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    food_id = db.Column(db.Integer, db.ForeignKey('food.id'), nullable=False)
    quantity = db.Column(db.Integer, default=1)

class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    buyer_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    seller_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    total = db.Column(db.Float, nullable=False)
    status = db.Column(db.String(20), default='paid')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class OrderItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey('order.id'), nullable=False)
    food_id = db.Column(db.Integer, db.ForeignKey('food.id'), nullable=False)
    quantity = db.Column(db.Integer, default=1)
    price = db.Column(db.Float, nullable=False)

class DeliverySettings(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    base_fee = db.Column(db.Float, default=200.0)
    price_per_100m = db.Column(db.Float, default=10.0)
    platform_profit = db.Column(db.Float, default=200.0)

class Driver(db.Model):
    id = db.Column(db.Integer, db.ForeignKey('user.id'), primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    last_name = db.Column(db.String(100), nullable=False)
    national_id = db.Column(db.String(20), unique=True, nullable=False)
    address = db.Column(db.String(300), nullable=False)
    bike_type = db.Column(db.String(100), nullable=False)
    id_front = db.Column(db.String(300))
    id_back = db.Column(db.String(300))
    bike_image = db.Column(db.String(300))
    status = db.Column(db.String(20), default='pending')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class DeliveryOrder(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey('order.id'), nullable=False)
    buyer_address = db.Column(db.String(300), nullable=False)
    buyer_lat = db.Column(db.Float, default=0.0)
    buyer_lng = db.Column(db.Float, default=0.0)
    seller_lat = db.Column(db.Float, default=0.0)
    seller_lng = db.Column(db.Float, default=0.0)
    distance_m = db.Column(db.Float, default=0.0)
    delivery_fee = db.Column(db.Float, default=0.0)
    driver_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    status = db.Column(db.String(20), default='pending')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Rating(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey('order.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    target_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    rating = db.Column(db.Integer, nullable=False)
    comment = db.Column(db.String(300))
    type = db.Column(db.String(20), default='seller')
    food_id = db.Column(db.Integer, db.ForeignKey('food.id'), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Offer(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    seller_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    title = db.Column(db.String(100), nullable=False)
    description = db.Column(db.String(300))
    discount_percent = db.Column(db.Float, default=0)
    free_item_id = db.Column(db.Integer, db.ForeignKey('food.id'), nullable=True)
    min_order = db.Column(db.Float, default=0)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    free_item = db.relationship('Food', foreign_keys=[free_item_id])

class ChatMessage(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    receiver_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    order_id = db.Column(db.Integer, db.ForeignKey('order.id'), nullable=True)
    message = db.Column(db.Text, nullable=False)
    is_read = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class DriverLocation(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    driver_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    order_id = db.Column(db.Integer, db.ForeignKey('order.id'), nullable=False)
    lat = db.Column(db.Float, nullable=False)
    lng = db.Column(db.Float, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

# ============================================================
# 7. دوال مساعدة
# ============================================================

def calculate_distance(lat1, lng1, lat2, lng2):
    R = 6371000
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    delta_phi = math.radians(lat2 - lat1)
    delta_lambda = math.radians(lng2 - lng1)
    a = math.sin(delta_phi/2)**2 + math.cos(phi1) * math.cos(phi2) * math.sin(delta_lambda/2)**2
    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1-a))
    return R * c

def init_categories():
    categories = [
        ('🥩', 'لحوم'), ('🍗', 'دجاج'), ('🍛', 'أطباق شرقية'),
        ('🍝', 'أطباق غربية'), ('🥗', 'مقبلات'), ('🍰', 'حلويات'),
        ('🥤', 'مشروبات'), ('🥪', 'ساندويشات')
    ]
    for icon, name in categories:
        if not Category.query.filter_by(name=name).first():
            db.session.add(Category(icon=icon, name=name))
    db.session.commit()

def init_delivery_settings():
    if not DeliverySettings.query.first():
        db.session.add(DeliverySettings(base_fee=200.0, price_per_100m=10.0, platform_profit=200.0))
        db.session.commit()

# ============================================================
# 8. نقاط نهاية المستخدم
# ============================================================

@app.route('/register', methods=['POST'])
def register():
    try:
        if request.content_type and 'multipart/form-data' in request.content_type:
            data = request.form
            files = request.files
        else:
            data = request.get_json()
            files = {}

        full_name = sanitize_input(data.get('full_name'))
        phone = sanitize_input(data.get('phone'))
        password = data.get('password')
        role = sanitize_input(data.get('role', 'user'))
        sam_phone = sanitize_input(data.get('sam_phone', ''))
        email = sanitize_input(data.get('email', ''))
        restaurant_name = sanitize_input(data.get('restaurant_name', ''))
        restaurant_address = sanitize_input(data.get('restaurant_address', ''))
        restaurant_lat = float(data.get('restaurant_lat', 0))
        restaurant_lng = float(data.get('restaurant_lng', 0))

        if not full_name or not phone or not password:
            return jsonify({'message': '❌ جميع الحقول مطلوبة'}), 400

        is_strong, msg = is_password_strong(password)
        if not is_strong:
            return jsonify({'message': msg}), 400

        if User.query.filter_by(phone=phone).first():
            return jsonify({'message': '⚠️ رقم الهاتف مسجل'}), 400

        hashed = bcrypt.generate_password_hash(password).decode('utf-8')
        user = User(
            full_name=full_name, phone=phone, password=hashed,
            role=role, sam_phone=sam_phone, email=email,
            restaurant_name=restaurant_name,
            restaurant_address=restaurant_address,
            restaurant_lat=restaurant_lat,
            restaurant_lng=restaurant_lng
        )

        if 'restaurant_image' in files:
            file = files['restaurant_image']
            if file and allowed_file(file.filename):
                filename = secure_filename(f"rest_{int(datetime.now().timestamp())}_{file.filename}")
                os.makedirs(os.path.join(app.config['UPLOAD_FOLDER']), exist_ok=True)
                file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
                file.save(file_path)
                compress_image(file_path)
                user.restaurant_image = f"/static/uploads/{filename}"

        db.session.add(user)
        db.session.commit()

        session['user_id'] = user.id
        session['user_name'] = user.full_name
        session['user_role'] = user.role

        return jsonify({
            'message': f'✅ مرحباً {full_name}!',
            'redirect': '/dashboard.html'
        }), 201

    except Exception as e:
        print(f"❌ خطأ في التسجيل: {e}")
        return jsonify({'message': f'❌ خطأ: {str(e)}'}), 500

@app.route('/login', methods=['POST'])
def login():
    try:
        data = request.get_json()
        phone = sanitize_input(data.get('phone'))
        password = data.get('password')

        if not phone or not password:
            return jsonify({'message': '❌ رقم الهاتف وكلمة المرور مطلوبة'}), 400

        user = User.query.filter_by(phone=phone).first()
        if user and bcrypt.check_password_hash(user.password, password):
            session['user_id'] = user.id
            session['user_name'] = user.full_name
            session['user_role'] = user.role
            return jsonify({
                'message': f'🎉 مرحباً {user.full_name}!',
                'redirect': '/dashboard.html'
            }), 200
        return jsonify({'message': '❌ بيانات غير صحيحة'}), 401

    except Exception as e:
        return jsonify({'message': f'❌ خطأ: {str(e)}'}), 500

@app.route('/get_user', methods=['GET'])
def get_user():
    if 'user_id' not in session:
        return jsonify({'error': 'غير مسجل'}), 401
    user = User.query.get(session['user_id'])
    return jsonify({
        'id': user.id,
        'name': user.full_name,
        'role': user.role,
        'phone': user.phone,
        'email': user.email,
        'sam_phone': user.sam_phone,
        'restaurant_name': user.restaurant_name,
        'restaurant_image': user.restaurant_image
    })

@app.route('/logout')
def logout():
    session.clear()
    return redirect('/app.html')

# ============================================================
# 9. نقاط نهاية المأكولات والفئات
# ============================================================

@app.route('/get_categories', methods=['GET'])
@cache.cached(timeout=300)
def get_categories():
    cats = Category.query.all()
    return jsonify([{'id': c.id, 'name': c.name, 'icon': c.icon} for c in cats])

@app.route('/get_foods_by_category/<int:cat_id>', methods=['GET'])
def get_foods_by_category(cat_id):
    foods = Food.query.filter_by(category_id=cat_id, is_active=True).all()
    result = []
    for f in foods:
        result.append({
            'id': f.id,
            'name': f.name,
            'description': f.description,
            'price': f.price,
            'image': f.image or '/static/uploads/default.png',
            'seller': f.seller.full_name,
            'seller_id': f.seller_id,
            'category': f.category.name
        })
    return jsonify(result)

@app.route('/add_food', methods=['POST'])
@limiter.limit("20 per hour")
def add_food():
    if 'user_id' not in session or session.get('user_role') != 'seller':
        return jsonify({'message': '❌ غير مصرح'}), 403

    name = sanitize_input(request.form.get('name'))
    description = sanitize_input(request.form.get('description'))
    price = request.form.get('price')
    category_id = request.form.get('category_id')
    image_path = None

    if 'image' in request.files:
        file = request.files['image']
        valid, msg = validate_image(file)
        if not valid:
            return jsonify({'message': msg}), 400
        filename = secure_filename(f"{int(datetime.now().timestamp())}_{file.filename}")
        os.makedirs(os.path.join(app.config['UPLOAD_FOLDER']), exist_ok=True)
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(file_path)
        compress_image(file_path)
        image_path = f"/static/uploads/{filename}"

    food = Food(
        name=name, description=description,
        price=float(price), image=image_path,
        category_id=int(category_id), seller_id=session['user_id']
    )
    db.session.add(food)
    db.session.commit()
    return jsonify({'message': f'✅ تم إضافة {name}!'}), 201

@app.route('/get_my_foods', methods=['GET'])
def get_my_foods():
    if 'user_id' not in session:
        return jsonify([]), 401
    foods = Food.query.filter_by(seller_id=session['user_id']).all()
    return jsonify([{
        'id': f.id,
        'name': f.name,
        'description': f.description,
        'price': f.price,
        'image': f.image or '/static/uploads/default.png',
        'category': f.category.name,
        'is_active': f.is_active
    } for f in foods])

@app.route('/delete_food/<int:food_id>', methods=['DELETE'])
def delete_food(food_id):
    if 'user_id' not in session:
        return jsonify({'message': 'غير مسجل'}), 401
    food = Food.query.get(food_id)
    if not food or food.seller_id != session['user_id']:
        return jsonify({'message': 'غير مصرح'}), 403
    db.session.delete(food)
    db.session.commit()
    return jsonify({'message': '✅ تم الحذف'}), 200

@app.route('/toggle_food/<int:food_id>', methods=['POST'])
def toggle_food(food_id):
    if 'user_id' not in session:
        return jsonify({'message': 'غير مسجل'}), 401
    food = Food.query.get(food_id)
    if not food or food.seller_id != session['user_id']:
        return jsonify({'message': 'غير مصرح'}), 403
    food.is_active = not food.is_active
    db.session.commit()
    return jsonify({'message': f'✅ تم {"تفعيل" if food.is_active else "إيقاف"} {food.name}'}), 200

# ============================================================
# 10. نقاط نهاية السلة
# ============================================================

@app.route('/add_to_cart', methods=['POST'])
def add_to_cart():
    if 'user_id' not in session:
        return jsonify({'message': 'يجب تسجيل الدخول'}), 401
    data = request.get_json()
    food_id = data.get('food_id')
    cart_item = Cart.query.filter_by(user_id=session['user_id'], food_id=food_id).first()
    if cart_item:
        cart_item.quantity += 1
    else:
        cart_item = Cart(user_id=session['user_id'], food_id=food_id, quantity=1)
        db.session.add(cart_item)
    db.session.commit()
    return jsonify({'message': '✅ أضيف للسلة'}), 200

@app.route('/get_cart', methods=['GET'])
def get_cart():
    if 'user_id' not in session:
        return jsonify({'items': [], 'total': 0}), 401
    cart = Cart.query.filter_by(user_id=session['user_id']).all()
    total = 0
    items = []
    for c in cart:
        food = Food.query.get(c.food_id)
        subtotal = food.price * c.quantity
        total += subtotal
        items.append({
            'food_id': c.food_id,
            'name': food.name,
            'price': food.price,
            'quantity': c.quantity,
            'image': food.image or '/static/uploads/default.png',
            'subtotal': subtotal,
            'seller_id': food.seller_id
        })
    return jsonify({'items': items, 'total': total})

@app.route('/clear_cart', methods=['POST'])
def clear_cart():
    if 'user_id' not in session:
        return jsonify({'message': 'غير مسجل'}), 401
    Cart.query.filter_by(user_id=session['user_id']).delete()
    db.session.commit()
    return jsonify({'message': '✅ تم إفراغ السلة'})

@app.route('/remove_from_cart/<int:food_id>', methods=['DELETE'])  # ✅ تم التصحيح
def remove_from_cart(food_id):
    if 'user_id' not in session:
        return jsonify({'message': 'غير مسجل'}), 401
    item = Cart.query.filter_by(user_id=session['user_id'], food_id=food_id).first()
    if item:
        if item.quantity > 1:
            item.quantity -= 1
        else:
            db.session.delete(item)
        db.session.commit()
    return jsonify({'message': '✅ تم التحديث'}), 200

# ============================================================
# 11. نقاط نهاية التوصيل والدفع
# ============================================================

@app.route('/get_seller_info/<int:food_id>', methods=['GET'])
def get_seller_info(food_id):
    food = Food.query.get(food_id)
    if not food:
        return jsonify({'error': 'غير موجود'}), 404
    seller = User.query.get(food.seller_id)
    return jsonify({
        'id': seller.id,
        'name': seller.full_name,
        'sam_phone': seller.sam_phone or 'لم يحدد',
        'restaurant_image': seller.restaurant_image,
        'restaurant_address': seller.restaurant_address
    })

@app.route('/calculate_delivery_fee', methods=['POST'])
def calculate_delivery_fee():
    data = request.get_json()
    buyer_lat = data.get('buyer_lat')
    buyer_lng = data.get('buyer_lng')
    seller_id = data.get('seller_id')
    settings = DeliverySettings.query.first()
    if not settings:
        settings = DeliverySettings(base_fee=200.0, price_per_100m=10.0, platform_profit=200.0)
        db.session.add(settings)
        db.session.commit()
    distance = calculate_distance(buyer_lat, buyer_lng, 33.5138, 36.2765)
    delivery_fee = settings.base_fee + (distance / 100) * settings.price_per_100m
    return jsonify({
        'distance': round(distance, 2),
        'delivery_fee': round(delivery_fee, 2),
        'base_fee': settings.base_fee,
        'platform_profit': settings.platform_profit,
        'driver_share': round(delivery_fee - settings.platform_profit, 2)
    })

@app.route('/create_order_with_delivery', methods=['POST'])
def create_order_with_delivery():
    if 'user_id' not in session:
        return jsonify({'message': 'يجب تسجيل الدخول'}), 401
    data = request.get_json()
    buyer_id = session['user_id']
    seller_id = data.get('seller_id')
    total = data.get('total')
    delivery_fee = data.get('delivery_fee')
    platform_profit = data.get('platform_profit', 200.0)
    buyer_address = sanitize_input(data.get('address'))
    buyer_lat = data.get('lat', 0)
    buyer_lng = data.get('lng', 0)

    if not seller_id:
        return jsonify({'message': '❌ البائع غير معروف'}), 400

    cart_items = Cart.query.filter_by(user_id=buyer_id).all()
    if not cart_items:
        return jsonify({'message': 'السلة فارغة'}), 400

    final_total = total + delivery_fee + platform_profit
    new_order = Order(buyer_id=buyer_id, seller_id=seller_id, total=final_total, status='paid')
    db.session.add(new_order)
    db.session.commit()

    for item in cart_items:
        food = Food.query.get(item.food_id)
        order_item = OrderItem(order_id=new_order.id, food_id=item.food_id, quantity=item.quantity, price=food.price)
        db.session.add(order_item)

    delivery_order = DeliveryOrder(
        order_id=new_order.id,
        buyer_address=buyer_address,
        buyer_lat=buyer_lat,
        buyer_lng=buyer_lng,
        delivery_fee=delivery_fee + platform_profit,
        status='pending'
    )
    db.session.add(delivery_order)

    Cart.query.filter_by(user_id=buyer_id).delete()
    db.session.commit()

    socketio.emit('new_order', {
        'order_id': new_order.id,
        'buyer': User.query.get(buyer_id).full_name,
        'total': final_total
    }, room=f'seller_{seller_id}')

    admins = User.query.filter_by(role='admin').all()
    for admin in admins:
        if admin.email:
            send_async_email(admin.email, 'طلب جديد', f'طلب جديد رقم {new_order.id} بقيمة {final_total} ل.س')

    return jsonify({
        'message': '✅ تم تأكيد الطلب!',
        'order_id': new_order.id,
        'delivery_fee': delivery_fee + platform_profit,
        'total': final_total
    }), 201

# ============================================================
# 12. نقاط نهاية السائقين
# ============================================================

@app.route('/register_driver', methods=['POST'])
@limiter.limit("2 per hour")
def register_driver():
    if 'user_id' not in session:
        return jsonify({'message': 'يجب تسجيل الدخول'}), 401

    full_name = sanitize_input(request.form.get('full_name'))
    last_name = sanitize_input(request.form.get('last_name'))
    national_id = sanitize_input(request.form.get('national_id'))
    address = sanitize_input(request.form.get('address'))
    bike_type = sanitize_input(request.form.get('bike_type'))

    if not all([full_name, last_name, national_id, address, bike_type]):
        return jsonify({'message': 'جميع الحقول مطلوبة'}), 400

    if Driver.query.filter_by(national_id=national_id).first():
        return jsonify({'message': '⚠️ الرقم الوطني مسجل'}), 400

    id_front_path = id_back_path = bike_image_path = None
    for key in ['id_front', 'id_back', 'bike_image']:
        if key in request.files:
            file = request.files[key]
            valid, msg = validate_image(file)
            if not valid:
                return jsonify({'message': msg}), 400
            filename = secure_filename(f"{key}_{session['user_id']}_{int(datetime.now().timestamp())}.{file.filename.rsplit('.', 1)[1].lower()}")
            os.makedirs(os.path.join(app.config['UPLOAD_FOLDER']), exist_ok=True)
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(file_path)
            compress_image(file_path)
            if key == 'id_front': id_front_path = f"/static/uploads/{filename}"
            elif key == 'id_back': id_back_path = f"/static/uploads/{filename}"
            else: bike_image_path = f"/static/uploads/{filename}"

    driver = Driver(
        id=session['user_id'], full_name=full_name, last_name=last_name,
        national_id=national_id, address=address, bike_type=bike_type,
        id_front=id_front_path, id_back=id_back_path, bike_image=bike_image_path,
        status='pending'
    )
    db.session.add(driver)
    db.session.commit()

    admins = User.query.filter_by(role='admin').all()
    for admin in admins:
        if admin.email:
            send_async_email(admin.email, 'طلب تسجيل سائق جديد', f'سائق جديد: {full_name} {last_name}\nالرقم الوطني: {national_id}')

    return jsonify({'message': '✅ تم تسجيل طلبك كسائق! سيتم مراجعته.'}), 201

@app.route('/get_available_deliveries', methods=['GET'])
def get_available_deliveries():
    if 'user_id' not in session:
        return jsonify({'error': 'غير مسجل'}), 401
    driver = Driver.query.filter_by(id=session['user_id'], status='approved').first()
    if not driver:
        return jsonify({'error': 'غير مصرح'}), 403

    orders = DeliveryOrder.query.filter_by(status='pending').order_by(DeliveryOrder.created_at.asc()).all()
    result = []
    for d in orders:
        result.append({
            'id': d.id,
            'order_id': d.order_id,
            'buyer_address': d.buyer_address,
            'distance': d.distance_m,
            'delivery_fee': d.delivery_fee,
            'buyer': d.order.buyer.full_name,
            'buyer_phone': d.order.buyer.phone,
            'created_at': d.created_at.strftime('%Y-%m-%d %H:%M')
        })
    return jsonify(result)

@app.route('/accept_delivery/<int:delivery_id>', methods=['POST'])
def accept_delivery(delivery_id):
    if 'user_id' not in session:
        return jsonify({'message': 'يجب تسجيل الدخول'}), 401
    driver = Driver.query.filter_by(id=session['user_id'], status='approved').first()
    if not driver:
        return jsonify({'message': 'غير مصرح'}), 403

    delivery = DeliveryOrder.query.get(delivery_id)
    if not delivery or delivery.status != 'pending':
        return jsonify({'message': 'الطلب غير متاح'}), 400

    delivery.driver_id = session['user_id']
    delivery.status = 'accepted'
    db.session.commit()

    socketio.emit('delivery_accepted', {'order_id': delivery.order_id, 'driver': driver.full_name}, room=f'user_{delivery.order.buyer_id}')
    return jsonify({'message': '✅ تم قبول طلب التوصيل!'}), 200

@app.route('/reject_delivery/<int:delivery_id>', methods=['POST'])
def reject_delivery(delivery_id):
    if 'user_id' not in session:
        return jsonify({'message': 'يجب تسجيل الدخول'}), 401
    driver = Driver.query.filter_by(id=session['user_id'], status='approved').first()
    if not driver:
        return jsonify({'message': 'غير مصرح'}), 403

    delivery = DeliveryOrder.query.get(delivery_id)
    if not delivery or delivery.status != 'pending':
        return jsonify({'message': 'الطلب غير متاح'}), 400

    delivery.status = 'cancelled'
    db.session.commit()
    return jsonify({'message': '❌ تم رفض الطلب'}), 200

@app.route('/update_delivery_status/<int:delivery_id>', methods=['POST'])
def update_delivery_status(delivery_id):
    if 'user_id' not in session:
        return jsonify({'message': 'يجب تسجيل الدخول'}), 401
    data = request.get_json()
    status = data.get('status')
    if status not in ['picked', 'delivered']:
        return jsonify({'message': 'حالة غير صالحة'}), 400

    delivery = DeliveryOrder.query.get(delivery_id)
    if not delivery or delivery.driver_id != session['user_id']:
        return jsonify({'message': 'غير مصرح'}), 403

    delivery.status = status
    db.session.commit()
    if status == 'delivered':
        order = Order.query.get(delivery.order_id)
        if order:
            order.status = 'completed'
            db.session.commit()
        socketio.emit('order_delivered', {'order_id': delivery.order_id}, room=f'user_{delivery.order.buyer_id}')
    return jsonify({'message': f'✅ تم تحديث الحالة إلى {status}'}), 200

@app.route('/get_my_deliveries', methods=['GET'])
def get_my_deliveries():
    if 'user_id' not in session:
        return jsonify({'error': 'غير مسجل'}), 401
    deliveries = DeliveryOrder.query.filter_by(driver_id=session['user_id']).order_by(DeliveryOrder.created_at.desc()).all()
    result = []
    for d in deliveries:
        result.append({
            'id': d.id,
            'order_id': d.order_id,
            'buyer_address': d.buyer_address,
            'distance': d.distance_m,
            'delivery_fee': d.delivery_fee,
            'status': d.status,
            'buyer': d.order.buyer.full_name,
            'buyer_phone': d.order.buyer.phone,
            'created_at': d.created_at.strftime('%Y-%m-%d %H:%M')
        })
    return jsonify(result)

@app.route('/update_driver_location', methods=['POST'])
def update_driver_location():
    if 'user_id' not in session:
        return jsonify({'message': 'غير مسجل'}), 401
    data = request.get_json()
    order_id = data.get('order_id')
    lat = data.get('lat')
    lng = data.get('lng')
    if not order_id or lat is None or lng is None:
        return jsonify({'message': 'بيانات ناقصة'}), 400
    delivery = DeliveryOrder.query.filter_by(order_id=order_id).first()
    if not delivery or delivery.driver_id != session['user_id']:
        return jsonify({'message': 'غير مصرح'}), 403
    location = DriverLocation.query.filter_by(driver_id=session['user_id'], order_id=order_id).first()
    if location:
        location.lat = lat
        location.lng = lng
        location.updated_at = datetime.utcnow()
    else:
        location = DriverLocation(driver_id=session['user_id'], order_id=order_id, lat=lat, lng=lng)
        db.session.add(location)
    db.session.commit()
    socketio.emit('driver_location_update', {'order_id': order_id, 'lat': lat, 'lng': lng}, room=f'order_{order_id}')
    return jsonify({'message': 'تم تحديث الموقع'}), 200

@app.route('/get_driver_location/<int:order_id>', methods=['GET'])
def get_driver_location(order_id):
    if 'user_id' not in session:
        return jsonify({'message': 'غير مسجل'}), 401
    location = DriverLocation.query.filter_by(order_id=order_id).first()
    if location:
        return jsonify({'lat': location.lat, 'lng': location.lng, 'updated_at': location.updated_at.strftime('%Y-%m-%d %H:%M:%S')})
    return jsonify({'lat': None, 'lng': None})

# ============================================================
# 13. نقاط نهاية المطاعم
# ============================================================

@app.route('/get_restaurants_list', methods=['GET'])
@cache.cached(timeout=60, key_prefix='restaurants_list')
def get_restaurants_list():
    restaurants = User.query.filter_by(role='seller', is_restaurant_active=True).filter(
        User.restaurant_lat != 0.0,
        User.restaurant_lng != 0.0
    ).all()
    result = []
    for r in restaurants:
        result.append({
            'id': r.id,
            'name': r.restaurant_name or r.full_name,
            'image': r.restaurant_image or '/static/uploads/default_restaurant.png',
            'address': r.restaurant_address or 'لا يوجد عنوان',
            'lat': r.restaurant_lat,
            'lng': r.restaurant_lng
        })
    return jsonify(result)

@app.route('/get_nearby_restaurants', methods=['POST'])
def get_nearby_restaurants():
    data = request.get_json()
    user_lat = data.get('lat')
    user_lng = data.get('lng')
    radius = data.get('radius', 10)

    if not user_lat or not user_lng:
        return jsonify({'error': 'الموقع غير محدد'}), 400

    restaurants = User.query.filter_by(role='seller', is_restaurant_active=True).filter(
        User.restaurant_lat != 0.0,
        User.restaurant_lng != 0.0
    ).all()

    nearby = []
    for r in restaurants:
        distance = calculate_distance(user_lat, user_lng, r.restaurant_lat, r.restaurant_lng)
        if distance / 1000 <= radius:
            nearby.append({
                'id': r.id,
                'name': r.restaurant_name or r.full_name,
                'image': r.restaurant_image or '/static/uploads/default_restaurant.png',
                'address': r.restaurant_address or 'لا يوجد عنوان',
                'lat': r.restaurant_lat,
                'lng': r.restaurant_lng,
                'distance': round(distance / 1000, 2)
            })
    nearby.sort(key=lambda x: x['distance'])
    return jsonify(nearby)

@app.route('/get_restaurant_info/<int:restaurant_id>', methods=['GET'])
def get_restaurant_info(restaurant_id):
    seller = User.query.get(restaurant_id)
    if not seller:
        return jsonify({'error': 'غير موجود'}), 404
    return jsonify({
        'name': seller.restaurant_name or seller.full_name,
        'image': seller.restaurant_image or '/static/uploads/default_restaurant.png',
        'address': seller.restaurant_address or 'لا يوجد عنوان'
    })

@app.route('/get_foods_by_seller/<int:seller_id>', methods=['GET'])
def get_foods_by_seller(seller_id):
    foods = Food.query.filter_by(seller_id=seller_id, is_active=True).all()
    seller = User.query.get(seller_id)
    result = []
    for f in foods:
        result.append({
            'id': f.id,
            'name': f.name,
            'description': f.description,
            'price': f.price,
            'image': f.image or '/static/uploads/default.png',
            'seller': seller.restaurant_name or seller.full_name
        })
    return jsonify(result)

# ============================================================
# 14. نقاط نهاية المدير
# ============================================================

@app.route('/admin/get_stats', methods=['GET'])
def admin_get_stats():
    if 'user_id' not in session or session.get('user_role') != 'admin':
        return jsonify({'error': 'غير مصرح'}), 403

    return jsonify({
        'total_users': User.query.count(),
        'total_sellers': User.query.filter_by(role='seller').count(),
        'total_drivers': Driver.query.count(),
        'pending_drivers': Driver.query.filter_by(status='pending').count(),
        'total_orders': Order.query.count(),
        'total_revenue': db.session.query(db.func.sum(Order.total)).scalar() or 0,
        'total_restaurants': User.query.filter_by(role='seller', is_restaurant_active=True).count()
    })

@app.route('/admin/recent_orders', methods=['GET'])
def admin_recent_orders():
    if 'user_id' not in session or session.get('user_role') != 'admin':
        return jsonify({'error': 'غير مصرح'}), 403

    orders = Order.query.order_by(Order.created_at.desc()).limit(10).all()
    return jsonify([{
        'id': o.id,
        'buyer': o.buyer.full_name,
        'seller': o.seller.full_name,
        'total': o.total,
        'status': o.status,
        'created_at': o.created_at.strftime('%Y-%m-%d %H:%M')
    } for o in orders])

@app.route('/admin/recent_users', methods=['GET'])
def admin_recent_users():
    if 'user_id' not in session or session.get('user_role') != 'admin':
        return jsonify({'error': 'غير مصرح'}), 403

    users = User.query.order_by(User.created_at.desc()).limit(10).all()
    return jsonify([{
        'id': u.id,
        'name': u.full_name,
        'phone': u.phone,
        'role': u.role,
        'created_at': u.created_at.strftime('%Y-%m-%d %H:%M')
    } for u in users])

@app.route('/admin/get_pending_drivers', methods=['GET'])  # ✅ تم التصحيح
def admin_get_pending_drivers():
    if 'user_id' not in session or session.get('user_role') != 'admin':
        return jsonify({'error': 'غير مصرح'}), 403

    drivers = Driver.query.filter_by(status='pending').all()
    result = []
    for d in drivers:
        user = User.query.get(d.id)
        result.append({
            'id': d.id,
            'full_name': d.full_name,
            'last_name': d.last_name,
            'national_id': d.national_id,
            'address': d.address,
            'bike_type': d.bike_type,
            'id_front': d.id_front,
            'id_back': d.id_back,
            'bike_image': d.bike_image,
            'phone': user.phone if user else 'غير معروف',
            'created_at': d.created_at.strftime('%Y-%m-%d %H:%M')
        })
    return jsonify(result)

@app.route('/admin/approve_driver/<int:driver_id>', methods=['POST'])  # ✅ تم التصحيح
def admin_approve_driver(driver_id):
    if 'user_id' not in session or session.get('user_role') != 'admin':
        return jsonify({'message': 'غير مصرح'}), 403

    driver = Driver.query.get(driver_id)
    if not driver:
        return jsonify({'message': 'السائق غير موجود'}), 404

    driver.status = 'approved'
    db.session.commit()
    return jsonify({'message': '✅ تم قبول السائق'}), 200

@app.route('/admin/reject_driver/<int:driver_id>', methods=['POST'])  # ✅ تم التصحيح
def admin_reject_driver(driver_id):
    if 'user_id' not in session or session.get('user_role') != 'admin':
        return jsonify({'message': 'غير مصرح'}), 403

    driver = Driver.query.get(driver_id)
    if not driver:
        return jsonify({'message': 'السائق غير موجود'}), 404

    driver.status = 'rejected'
    db.session.commit()
    return jsonify({'message': '❌ تم رفض السائق'}), 200

@app.route('/admin/dashboard_stats', methods=['GET'])  # ✅ تم التصحيح
def admin_dashboard_stats():
    if 'user_id' not in session or session.get('user_role') != 'admin':
        return jsonify({'error': 'غير مصرح'}), 403

    today = datetime.now().date()
    month_start = today.replace(day=1)
    stats = {}
    stats['total_users'] = User.query.count()
    stats['total_sellers'] = User.query.filter_by(role='seller').count()
    stats['total_drivers'] = Driver.query.count()
    stats['pending_drivers'] = Driver.query.filter_by(status='pending').count()
    stats['total_orders'] = Order.query.count()
    stats['total_revenue'] = db.session.query(db.func.sum(Order.total)).scalar() or 0
    stats['daily_orders'] = Order.query.filter(db.func.date(Order.created_at) == today).count()
    stats['daily_revenue'] = db.session.query(db.func.sum(Order.total)).filter(db.func.date(Order.created_at) == today).scalar() or 0
    stats['monthly_orders'] = Order.query.filter(Order.created_at >= month_start).count()
    stats['monthly_revenue'] = db.session.query(db.func.sum(Order.total)).filter(Order.created_at >= month_start).scalar() or 0

    seller_orders = defaultdict(float)
    for o in Order.query.all():
        seller_orders[o.seller_id] += o.total
    top_sellers = sorted(seller_orders.items(), key=lambda x: x[1], reverse=True)[:5]
    stats['top_sellers'] = [{'id': sid, 'name': User.query.get(sid).full_name, 'revenue': rev} for sid, rev in top_sellers]

    food_sales = defaultdict(int)
    for item in OrderItem.query.all():
        food_sales[item.food_id] += item.quantity
    top_foods = sorted(food_sales.items(), key=lambda x: x[1], reverse=True)[:5]
    stats['top_foods'] = [{'id': fid, 'name': Food.query.get(fid).name, 'quantity': qty} for fid, qty in top_foods]

    return jsonify(stats)

# ============================================================
# 15. نقاط نهاية التقييمات والعروض
# ============================================================

@app.route('/rate', methods=['POST'])
def rate():
    if 'user_id' not in session:
        return jsonify({'message': 'يجب تسجيل الدخول'}), 401

    data = request.get_json()
    order_id = data.get('order_id')
    target_id = data.get('target_id')
    rating = data.get('rating')
    comment = sanitize_input(data.get('comment', ''))
    type_ = data.get('type', 'seller')
    food_id = data.get('food_id')

    if not rating or not (1 <= int(rating) <= 5):
        return jsonify({'message': 'التقييم بين 1 و 5'}), 400

    order = Order.query.get(order_id)
    if not order or order.buyer_id != session['user_id']:
        return jsonify({'message': 'غير مصرح'}), 403

    existing = Rating.query.filter_by(order_id=order_id, user_id=session['user_id'], type=type_).first()
    if existing:
        existing.rating = int(rating)
        existing.comment = comment
    else:
        new_rating = Rating(
            order_id=order_id, user_id=session['user_id'],
            target_id=target_id, rating=int(rating),
            comment=comment, type=type_, food_id=food_id
        )
        db.session.add(new_rating)

    db.session.commit()
    return jsonify({'message': '✅ تم إضافة التقييم'}), 200

@app.route('/get_ratings/<int:target_id>', methods=['GET'])  # ✅ تم التصحيح
def get_ratings(target_id):
    type_ = request.args.get('type', 'seller')
    ratings = Rating.query.filter_by(target_id=target_id, type=type_).order_by(Rating.created_at.desc()).limit(10).all()
    return jsonify([{
        'user': r.user.full_name,
        'rating': r.rating,
        'comment': r.comment,
        'created_at': r.created_at.strftime('%Y-%m-%d %H:%M')
    } for r in ratings])

@app.route('/add_offer', methods=['POST'])
def add_offer():
    if 'user_id' not in session or session.get('user_role') != 'seller':
        return jsonify({'message': 'غير مصرح'}), 403

    data = request.get_json()
    offer = Offer(
        seller_id=session['user_id'],
        title=sanitize_input(data.get('title')),
        description=sanitize_input(data.get('description')),
        discount_percent=data.get('discount_percent', 0),
        free_item_id=data.get('free_item_id'),
        min_order=data.get('min_order', 0)
    )
    db.session.add(offer)
    db.session.commit()
    return jsonify({'message': '✅ تم إضافة العرض'}), 201

@app.route('/get_offers', methods=['GET'])  # ✅ تم التصحيح
def get_offers():
    offers = Offer.query.filter_by(is_active=True).all()
    return jsonify([{
        'id': o.id,
        'title': o.title,
        'description': o.description,
        'discount_percent': o.discount_percent,
        'free_item': o.free_item.name if o.free_item else None,
        'min_order': o.min_order,
        'seller': o.seller.full_name
    } for o in offers])

# ============================================================
# 16. نقاط نهاية الطلبات المتقدمة
# ============================================================

@app.route('/get_my_orders', methods=['GET'])
def get_my_orders():
    if 'user_id' not in session:
        return jsonify({'error': 'غير مسجل'}), 401

    orders = Order.query.filter_by(buyer_id=session['user_id']).order_by(Order.created_at.desc()).all()
    result = []
    for order in orders:
        delivery = DeliveryOrder.query.filter_by(order_id=order.id).first()
        rating = Rating.query.filter_by(order_id=order.id, user_id=session['user_id']).first()
        result.append({
            'id': order.id,
            'seller': order.seller.full_name,
            'total': order.total,
            'status': order.status,
            'delivery_status': delivery.status if delivery else 'no_delivery',
            'created_at': order.created_at.strftime('%Y-%m-%d %H:%M'),
            'items': [{'name': item.food.name, 'quantity': item.quantity, 'price': item.price} for item in order.items],
            'rating': rating.rating if rating else None,
            'can_cancel': order.status == 'paid' and (delivery is None or delivery.status in ['pending', 'accepted'])
        })
    return jsonify(result)

@app.route('/cancel_order/<int:order_id>', methods=['POST'])
def cancel_order(order_id):
    if 'user_id' not in session:
        return jsonify({'message': 'يجب تسجيل الدخول'}), 401

    order = Order.query.get(order_id)
    if not order or order.buyer_id != session['user_id']:
        return jsonify({'message': 'غير مصرح'}), 403

    delivery = DeliveryOrder.query.filter_by(order_id=order.id).first()
    if order.status != 'paid' or (delivery and delivery.status not in ['pending', 'accepted']):
        return jsonify({'message': 'لا يمكن الإلغاء'}), 400

    order.status = 'cancelled'
    if delivery:
        delivery.status = 'cancelled'
    db.session.commit()
    return jsonify({'message': '✅ تم الإلغاء'}), 200

# ============================================================
# 17. التواصل والدعم
# ============================================================

@app.route('/contact', methods=['POST'])
def contact():
    data = request.get_json()
    name = sanitize_input(data.get('name'))
    email = sanitize_input(data.get('email'))
    message = sanitize_input(data.get('message'))

    if not name or not email or not message:
        return jsonify({'message': 'جميع الحقول مطلوبة'}), 400

    admins = User.query.filter_by(role='admin').all()
    for admin in admins:
        if admin.email:
            send_async_email(admin.email, f'رسالة جديدة من {name}', f'البريد: {email}\n\nالرسالة:\n{message}')

    return jsonify({'message': '✅ تم إرسال رسالتك'}), 200

# ============================================================
# 18. الملفات الثابتة
# ============================================================

@app.route('/static/<path:filename>')
def serve_static(filename):
    return send_from_directory('static', filename)

@app.route('/<path:filename>')
def serve_files(filename):
    return send_from_directory(BASE_DIR, filename)

@app.route('/')
def index():
    return send_from_directory(BASE_DIR, 'app.html')

# ============================================================
# 19. تشغيل التطبيق
# ============================================================

if __name__ == '__main__':
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    with app.app_context():
        db.create_all()
        init_categories()
        init_delivery_settings()
        print('=' * 60)
        print('🍽️  Food Sirya - النظام المتكامل')
        print('=' * 60)
        print(f'✅ تم ربط قاعدة البيانات: {db_path}')
        print(f'📁 مجلد الصور: {app.config["UPLOAD_FOLDER"]}')
        print('=' * 60)
        print('🌐 افتح المتصفح على: http://127.0.0.1:5000')
        print('👑 حساب المدير: قم بتحديث دورك يدوياً في قاعدة البيانات')
        print('=' * 60)
socketio.run(app, host='0.0.0.0', port=5000)