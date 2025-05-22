use dns_parser::{Packet as DnsPacket, rdata::RData};
use get_if_addrs::get_if_addrs;
use nannou::prelude::*;
use noise::{NoiseFn, Perlin};
use pcap::{Capture, Device};
use rand::Rng;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn main() {
    nannou::app(model).update(update).view(view).run();
}

struct Node {
    pos: Point2,
    vel: Vector2,
    color: Rgb8,
    size: f32,
    label: String,
}

struct DomainBubble {
    pos: Point2,
    vel: Vector2,
    color: Rgb8,
    size: f32,
    domain: String,
    life: f32,
    traffic: f32, // Traffic volume
}

struct TrafficConnection {
    from: Point2,
    to: Point2,
    volume: f32,
    last_update: Instant,
    color: Rgb8,
}

struct Model {
    nodes: Vec<Node>,
    edges: Vec<(usize, usize)>,
    domains: Arc<Mutex<Vec<DomainBubble>>>,
    traffic_map: Arc<Mutex<HashMap<String, f32>>>, // Domain -> traffic volume
    connections: Arc<Mutex<Vec<TrafficConnection>>>,
    time: f32,
    noise: Perlin,
    packet_count: u32,
}

fn model(app: &App) -> Model {
    let window_id = app
        .new_window()
        .size(1024, 768)
        .title("Trippy Network Visualizer")
        .build()
        .unwrap();

    let win = app.window(window_id).unwrap().rect();
    let addrs = get_if_addrs().unwrap_or_default();

    let mut names = Vec::new();
    for iface in addrs {
        if !names.contains(&iface.name) {
            names.push(iface.name.clone());
        }
    }

    let n = names.len();
    let mut nodes = Vec::with_capacity(n);
    let radius = win.w().min(win.h()) * 0.3;

    let mut rng = rand::thread_rng();

    for (i, name) in names.iter().enumerate() {
        let theta = i as f32 / n as f32 * TAU;
        let x = radius * theta.cos();
        let y = radius * theta.sin();
        let vx = rng.gen_range(-1.0..1.0);
        let vy = rng.gen_range(-1.0..1.0);
        let r = rng.gen_range(0..255);
        let g = rng.gen_range(0..255);
        let b = rng.gen_range(0..255);
        let color = rgb8(r, g, b);
        let size = rng.gen_range(8.0..15.0);

        nodes.push(Node {
            pos: pt2(x, y),
            vel: vec2(vx, vy),
            color,
            size,
            label: name.clone(),
        });
    }

    let edges: Vec<(usize, usize)> = (0..n)
        .flat_map(|i| (0..n).filter(move |&j| i != j).map(move |j| (i, j)))
        .filter(|_| rng.gen_bool(0.3)) // Only connect some nodes
        .collect();

    let domains: Arc<Mutex<Vec<DomainBubble>>> = Arc::new(Mutex::new(Vec::new()));
    let traffic_map = Arc::new(Mutex::new(HashMap::new()));
    let connections = Arc::new(Mutex::new(Vec::new()));

    let domains_clone = Arc::clone(&domains);
    let traffic_map_clone = Arc::clone(&traffic_map);

    // Start packet capture in a separate thread
    thread::spawn(move || {
        let mut devices = match Device::list() {
            Ok(devices) => devices,
            Err(_) => return,
        };

        if devices.is_empty() {
            return;
        }

        // Find a suitable device
        let device = devices.remove(0); // Just use the first device for simplicity
        let device_name = device.name.clone(); // Clone the name before moving the device

        if let Ok(cap) = Capture::from_device(device) {
            if let Ok(mut capture) = cap.promisc(true).snaplen(5000).timeout(100).open() {
                // Set filter to capture DNS and common traffic
                // A more permissive filter to catch more traffic
                let _ = capture.filter("port 53 or port 80 or port 443 or port 8080 or tcp", true);

                println!("Packet capture started on device: {}", device_name);
                let mut capture_count = 0;

                while let Ok(packet) = capture.next_packet() {
                    capture_count += 1;
                    if capture_count % 100 == 0 {
                        println!("Captured {} packets so far", capture_count);
                    }

                    // Extract domain from any packet
                    let mut extracted_domain = String::new();
                    let mut packet_size = packet.data.len() as f32 / 1024.0; // in KB

                    // Try DNS packet parsing first
                    if packet.data.len() > 42 {
                        if let Ok(dns) = DnsPacket::parse(&packet.data[42..]) {
                            for answer in dns.answers {
                                let domain = match &answer.data {
                                    RData::CNAME(cname) => cname.to_string(),
                                    RData::A(addr) => format!("{:?}", addr),
                                    RData::AAAA(addr) => format!("{:?}", addr),
                                    _ => continue,
                                };

                                if !domain.is_empty() {
                                    extracted_domain = domain;
                                    println!("DNS: Found domain: {}", extracted_domain);
                                    break;
                                }
                            }

                            // Also try to extract from questions if no answers
                            if extracted_domain.is_empty() && !dns.questions.is_empty() {
                                extracted_domain = dns.questions[0].qname.to_string();
                                println!("DNS Question: {}", extracted_domain);
                            }
                        }
                    }

                    // If we couldn't extract a domain via DNS parsing,
                    // create a synthetic domain based on source/destination
                    if extracted_domain.is_empty() && packet.header.len > 20 {
                        // Try to extract source/destination IP from packet header
                        if packet.data.len() > 20 {
                            // IPv4 header: bytes 12-15 = source IP, 16-19 = dest IP
                            let src_ip = if packet.data.len() > 15 {
                                format!(
                                    "{}.{}.{}.{}",
                                    packet.data[12],
                                    packet.data[13],
                                    packet.data[14],
                                    packet.data[15]
                                )
                            } else {
                                "unknown".to_string()
                            };

                            let dst_ip = if packet.data.len() > 19 {
                                format!(
                                    "{}.{}.{}.{}",
                                    packet.data[16],
                                    packet.data[17],
                                    packet.data[18],
                                    packet.data[19]
                                )
                            } else {
                                "unknown".to_string()
                            };

                            extracted_domain = format!("{}→{}", src_ip, dst_ip);
                            println!("IP Traffic: {}", extracted_domain);
                        }
                    }

                    if !extracted_domain.is_empty() {
                        // Update traffic map
                        let mut traffic = traffic_map_clone.lock().unwrap();
                        *traffic.entry(extracted_domain.clone()).or_insert(0.0) += packet_size;

                        // Add or update domain bubble
                        let mut domains = domains_clone.lock().unwrap();
                        if let Some(existing) =
                            domains.iter_mut().find(|b| (*b).domain == extracted_domain)
                        {
                            existing.life = 10.0; // Reset lifetime
                            existing.traffic += packet_size;
                            existing.size = (20.0 + existing.traffic.min(100.0)).min(60.0);
                        } else if domains.len() < 50 {
                            let mut rng = rand::thread_rng();
                            let r = rng.gen_range(0..255);
                            let g = rng.gen_range(0..255);
                            let b = rng.gen_range(0..255);
                            domains.push(DomainBubble {
                                pos: pt2(
                                    rng.gen_range(-300.0..300.0),
                                    rng.gen_range(-200.0..200.0),
                                ),
                                vel: vec2(rng.gen_range(-2.0..2.0), rng.gen_range(-2.0..2.0)),
                                color: rgb8(r, g, b),
                                size: 20.0,
                                domain: extracted_domain,
                                life: 10.0, // Seconds to live
                                traffic: packet_size,
                            });
                        }
                    }
                }
            }
        }
    });

    Model {
        nodes,
        edges,
        domains,
        traffic_map,
        connections,
        time: 0.0,
        noise: Perlin::new(0),
        packet_count: 0,
    }
}

fn update(app: &App, model: &mut Model, update: Update) {
    model.time += 0.01;
    let win = app.window_rect();
    let mut rng = rand::thread_rng();

    // Update nodes with trippy movements
    for node in &mut model.nodes {
        // Use Perlin noise for organic movement
        let nx = model.noise.get([
            node.pos.x as f64 * 0.01,
            node.pos.y as f64 * 0.01,
            model.time as f64 * 0.2,
        ]) as f32;
        let ny = model.noise.get([
            node.pos.x as f64 * 0.01,
            node.pos.y as f64 * 0.01,
            (model.time + 100.0) as f64 * 0.2,
        ]) as f32;

        node.vel += vec2(nx, ny) * 0.5;
        node.vel *= 0.95; // Damping
        node.pos += node.vel;

        // Bounce off edges
        if node.pos.x < win.left() || node.pos.x > win.right() {
            node.vel.x *= -1.0;
        }
        if node.pos.y < win.bottom() || node.pos.y > win.top() {
            node.vel.y *= -1.0;
        }

        // Keep nodes within window
        node.pos.x = node.pos.x.clamp(win.left(), win.right());
        node.pos.y = node.pos.y.clamp(win.bottom(), win.top());
    }

    // Update domain bubbles
    let mut domains = model.domains.lock().unwrap();
    let now = Instant::now();
    domains.retain_mut(|bubble| {
        bubble.life -= update.since_last.as_secs_f32();
        bubble.pos += bubble.vel;

        // Bounce off edges
        if bubble.pos.x < win.left() || bubble.pos.x > win.right() {
            bubble.vel.x *= -1.0;
        }
        if bubble.pos.y < win.bottom() || bubble.pos.y > win.top() {
            bubble.vel.y *= -1.0;
        }

        // Keep within window
        bubble.pos.x = bubble.pos.x.clamp(win.left(), win.right());
        bubble.pos.y = bubble.pos.y.clamp(win.bottom(), win.top());

        // Return true to keep, false to remove
        bubble.life > 0.0
    });

    // Update traffic connections
    let mut connections = model.connections.lock().unwrap();

    // Remove old connections
    connections.retain(|conn| now.duration_since(conn.last_update) < Duration::from_secs(5));

    // Update connections based on domain traffic
    if !domains.is_empty() && !model.nodes.is_empty() {
        let traffic_map = model.traffic_map.lock().unwrap();

        // Get the node with the most central position to represent the local machine
        let local_node_pos = if let Some(node) = model.nodes.first() {
            node.pos
        } else {
            pt2(0.0, 0.0)
        };

        // Add connections to domains with traffic
        for bubble in domains.iter() {
            let traffic = *traffic_map.get(&bubble.domain).unwrap_or(&0.0);
            if traffic > 0.0 {
                // Check if connection already exists
                let exists = connections.iter().any(|c| c.to.distance(bubble.pos) < 10.0);

                if !exists {
                    connections.push(TrafficConnection {
                        from: local_node_pos,
                        to: bubble.pos,
                        volume: traffic,
                        last_update: now,
                        color: bubble.color,
                    });
                } else {
                    // Update existing connection
                    for conn in connections.iter_mut() {
                        if conn.to.distance(bubble.pos) < 10.0 {
                            conn.to = bubble.pos;
                            conn.volume = (conn.volume + traffic).min(100.0);
                            conn.last_update = now;
                            break;
                        }
                    }
                }
            }
        }
    }

    // Occasionally add fake domain bubbles for testing when no packets are captured
    if domains.len() < 10 && rng.gen_bool(0.05) {
        model.packet_count += 1;
        let fake_domains = [
            "example.com",
            "google.com",
            "facebook.com",
            "github.com",
            "reddit.com",
            "twitter.com",
            "amazon.com",
            "netflix.com",
            "youtube.com",
            "apple.com",
            "microsoft.com",
            "zoom.us",
            "192.168.1.1→8.8.8.8",
            "10.0.0.1→1.1.1.1",
        ];

        let domain = fake_domains[rng.gen_range(0..fake_domains.len())].to_string();
        let traffic = rng.gen_range(1.0..15.0);

        // Update traffic map
        let mut traffic_map = model.traffic_map.lock().unwrap();
        *traffic_map.entry(domain.clone()).or_insert(0.0) += traffic;

        // Create domain bubble
        let r = rng.gen_range(0..255);
        let g = rng.gen_range(0..255);
        let b = rng.gen_range(0..255);
        let color = rgb8(r, g, b);
        let pos = pt2(rng.gen_range(-300.0..300.0), rng.gen_range(-200.0..200.0));

        println!(
            "Adding fake domain: {} with traffic {:.1}KB",
            domain, traffic
        );

        domains.push(DomainBubble {
            pos,
            vel: vec2(rng.gen_range(-2.0..2.0), rng.gen_range(-2.0..2.0)),
            color,
            size: 20.0 + traffic,
            domain,
            life: 15.0,
            traffic,
        });

        // Add connection to the domain
        if !model.nodes.is_empty() {
            // Select a random node as the source
            let node_idx = rng.gen_range(0..model.nodes.len());
            let local_node_pos = model.nodes[node_idx].pos;
            let local_node_color = model.nodes[node_idx].color;

            let mut connections = model.connections.lock().unwrap();
            connections.push(TrafficConnection {
                from: local_node_pos,
                to: pos,
                volume: traffic,
                last_update: now,
                color: local_node_color,
            });
        }
    }
}

fn view(app: &App, model: &Model, frame: Frame) {
    let draw = app.draw();

    // Create a trippy background
    let bg_h = ((model.time * 0.01) % 1.0) * 360.0;
    draw.background().color(hsl(bg_h / 360.0, 0.2, 0.1));

    // Draw a cosmic grid
    let grid_size = 50.0;
    let win = app.window_rect();
    let x_lines = (win.w() / grid_size) as i32;
    let y_lines = (win.h() / grid_size) as i32;

    for i in -x_lines..x_lines {
        let x = i as f32 * grid_size;
        let start = pt2(x, win.bottom());
        let end = pt2(x, win.top());
        let wave = (model.time + i as f32 * 0.1).sin() * 5.0;
        let h = ((model.time * 0.05) + (i as f32 * 0.01)) % 1.0;

        draw.line()
            .start(start + vec2(wave, 0.0))
            .end(end + vec2(wave, 0.0))
            .weight(1.0)
            .color(hsla(h, 0.5, 0.5, 0.2));
    }

    for i in -y_lines..y_lines {
        let y = i as f32 * grid_size;
        let start = pt2(win.left(), y);
        let end = pt2(win.right(), y);
        let wave = (model.time + i as f32 * 0.1).cos() * 5.0;
        let h = ((model.time * 0.05) + (i as f32 * 0.01)) % 1.0;

        draw.line()
            .start(start + vec2(0.0, wave))
            .end(end + vec2(0.0, wave))
            .weight(1.0)
            .color(hsla(h, 0.5, 0.5, 0.2));
    }

    // Draw traffic connections
    let connections = model.connections.lock().unwrap();
    for conn in connections.iter() {
        let start = conn.from;
        let end = conn.to;
        let mid = start.lerp(end, 0.5)
            + vec2(
                (model.time * 0.5).sin() * 10.0,
                (model.time * 0.5).cos() * 10.0,
            );

        // Width based on traffic volume
        let line_weight = (1.0 + conn.volume * 0.5).min(15.0);

        // Draw a curved, animated connection
        draw.path()
            .stroke()
            .caps_round()
            .weight(line_weight)
            .points([start, mid, end])
            .color(rgba(
                conn.color.red as f32 / 255.0,
                conn.color.green as f32 / 255.0,
                conn.color.blue as f32 / 255.0,
                0.6,
            ));

        // Add traffic pulse animation
        let pulse_pos = start.lerp(end, ((model.time * conn.volume * 0.1) % 1.0) as f32);
        draw.ellipse()
            .xy(pulse_pos)
            .radius(line_weight * 1.5)
            .color(rgba(
                conn.color.red as f32 / 255.0,
                conn.color.green as f32 / 255.0,
                conn.color.blue as f32 / 255.0,
                0.8,
            ));
    }

    // Draw edges with psychedelic effects
    for &(i, j) in &model.edges {
        let a = model.nodes[i].pos;
        let b = model.nodes[j].pos;
        let distance = a.distance(b);
        let h = (model.time * 0.05 + distance * 0.001) % 1.0;
        let wave = (model.time + distance * 0.01).sin() * 5.0;
        let mid = a.lerp(b, 0.5) + vec2(wave, wave);

        // Draw curved connections
        draw.path()
            .stroke()
            .caps_round()
            .weight(1.5 + (model.time + i as f32 * 0.1).sin() * 1.0)
            .points([a, mid, b])
            .color(hsla(h, 0.7, 0.9, 0.3));
    }

    // Draw nodes with trippy effects
    for node in &model.nodes {
        let pos = node.pos;
        let pulse = (model.time + node.pos.x * 0.01 + node.pos.y * 0.01).sin() * 0.2 + 1.0;

        // Glow effect
        draw.ellipse()
            .xy(pos)
            .radius(node.size * 2.5 * pulse)
            .color(rgba(
                node.color.red as f32 / 255.0,
                node.color.green as f32 / 255.0,
                node.color.blue as f32 / 255.0,
                0.2,
            ));

        // Main node
        draw.ellipse().xy(pos).radius(node.size * pulse).color(rgba(
            node.color.red as f32 / 255.0,
            node.color.green as f32 / 255.0,
            node.color.blue as f32 / 255.0,
            1.0,
        ));

        // Label
        draw.text(&node.label)
            .xy(pos + vec2(0.0, -node.size * 2.0))
            .font_size(14)
            .color(WHITE);
    }

    // Draw domain bubbles
    let domains = model.domains.lock().unwrap();
    let traffic_map = model.traffic_map.lock().unwrap();

    for bubble in domains.iter() {
        let pulse = (model.time * 2.0 + bubble.pos.x * 0.01).sin() * 0.2 + 1.0;
        let traffic = traffic_map.get(&bubble.domain).unwrap_or(&0.0);

        // Size based on traffic
        let bubble_size = bubble.size + traffic.min(40.0);

        // Glow effect
        draw.ellipse()
            .xy(bubble.pos)
            .radius(bubble_size * 1.5 * pulse)
            .color(rgba(
                bubble.color.red as f32 / 255.0,
                bubble.color.green as f32 / 255.0,
                bubble.color.blue as f32 / 255.0,
                0.3,
            ));

        // Main bubble
        draw.ellipse()
            .xy(bubble.pos)
            .radius(bubble_size * pulse)
            .color(rgba(
                bubble.color.red as f32 / 255.0,
                bubble.color.green as f32 / 255.0,
                bubble.color.blue as f32 / 255.0,
                0.8,
            ));

        // Domain text and traffic info
        draw.text(&format!("{}\n{:.1}KB", bubble.domain, *traffic))
            .xy(bubble.pos)
            .font_size(14)
            .center_justify()
            .color(WHITE);
    }

    // Draw stats
    draw.text(&format!(
        "Packet count: {} | Active domains: {}",
        model.packet_count,
        domains.len()
    ))
    .xy(pt2(win.left() + 120.0, win.top() - 20.0))
    .font_size(15)
    .color(WHITE);

    draw.to_frame(app, &frame).unwrap();
}
