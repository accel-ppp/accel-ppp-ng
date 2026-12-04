#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <string.h>
#include <arpa/inet.h>

#include "events.h"
#include "log.h"
#include "list.h"
#include "spinlock.h"
#include "backup.h"
#include "ap_session_backup.h"

#include "cli.h"
#include "ipdb.h"

#ifdef RADIUS
#include "radius.h"
#endif

#include "memdebug.h"

struct ippool_t;

typedef void (*generate_func)(struct ippool_t *);

struct ippool_t
{
	struct list_head entry;
	char *name;
	struct list_head gw_list;
	struct list_head tunnel_list;
	struct list_head items;
	/*
	 * Addresses handed out by get_ip() and not yet returned. Without this
	 * a leased address has no representation in the pool at all, and a
	 * reload has no way to tell which addresses are still in use.
	 */
	struct list_head used;
	uint32_t startip;
	uint32_t endip;
	struct ippool_t *next;
	generate_func generate;
	spinlock_t lock;
	/* dropped from the configuration; drains as its leases are returned */
	int dead;
	/* only used while ippool_reload() is reconciling */
	struct ippool_t *final;
};

struct ippool_item_t
{
	struct list_head entry;
	struct ippool_t *pool;
	/* address is no longer configured: free on release instead of reusing */
	int stale;
	/*
	 * Another pool's copy of this address, set aside by a reload because
	 * the address was leased at the time. put_ip() hands it to that pool.
	 */
	struct ippool_item_t *replacement;
	struct ipv4db_item_t it;
};

struct ipaddr_t
{
	struct list_head entry;
	in_addr_t addr;
};

static struct ipdb_t ipdb;

static in_addr_t conf_gw_ip_address;
static int conf_shuffle;

#ifdef RADIUS
static int conf_vendor = 0;
static int conf_attr = 88; // Framed-Pool
#endif

static int cnt;
static LIST_HEAD(pool_list);
/*
 * Pools dropped from the configuration. They are kept because addresses
 * leased out of them still point back at them, and because a later reload
 * has to be able to see those leases.
 */
static LIST_HEAD(dead_pools);
static struct ippool_t *def_pool;

struct ippool_t *create_pool(char *name)
{
	struct ippool_t *p = malloc(sizeof(*p));

	memset(p, 0, sizeof(*p));
	p->name = name;

	INIT_LIST_HEAD(&p->gw_list);
	INIT_LIST_HEAD(&p->tunnel_list);
	INIT_LIST_HEAD(&p->items);
	INIT_LIST_HEAD(&p->used);
	spinlock_init(&p->lock);

	if (name)
		list_add_tail(&p->entry, &pool_list);

	return p;
}

struct ippool_t *find_pool(char *name, int create)
{
	struct ippool_t *p;

	list_for_each_entry(p, &pool_list, entry) {
		if (!strcmp(p->name, name)) {
			/*
			 * The pool owns its name, so the copy the caller
			 * allocated for us is redundant. Releasing it here
			 * matters on reload, where every range option looks
			 * its pool up again.
			 */
			if (create)
				_free(name);
			return p;
		}
	}

	if (create)
		return create_pool(name);

	return NULL;
}

static void parse_gw_ip_address(const char *val)
{
	char addr[17];
	char *ptr;

	if (!val)
		return;

	ptr = strchr(val, '/');
	if (ptr) {
		// safeguard, don't crash on oversized or undersized strings
		if (ptr - val > 15 || ptr - val < 7)
			return;
		memcpy(addr, val, ptr - val);
		addr[ptr - val] = 0;
		conf_gw_ip_address = inet_addr(addr);
	}
	else
		conf_gw_ip_address = inet_addr(val);
}

//parses ranges like x.x.x.x/mask
static int parse1(const char *str, uint32_t *begin, uint32_t *end)
{
	int n;
	unsigned int f1, f2, f3, f4, m;

	n = sscanf(str, "%u.%u.%u.%u/%u",&f1, &f2, &f3, &f4, &m);
	if (n != 5)
		return -1;
	if (f1 > 255)
		return -1;
	if (f2 > 255)
		return -1;
	if (f3 > 255)
		return -1;
	if (f4 > 255)
		return -1;
	if (m == 0 || m > 32)
		return -1;

	*begin = (f1 << 24) | (f2 << 16) | (f3 << 8) | f4;

	m = m == 32 ? 0 : ((1 << (32 - m)) - 1);
	*end = *begin | m;

	return 0;
}

//parses ranges like x.x.x.x-y
static int parse2(const char *str, uint32_t *begin, uint32_t *end)
{
	int n;
	unsigned int f1, f2, f3, f4, f5;

	n = sscanf(str, "%u.%u.%u.%u-%u",&f1, &f2, &f3, &f4, &f5);
	if (n != 5)
		return -1;
	if (f1 > 255)
		return -1;
	if (f2 > 255)
		return -1;
	if (f3 > 255)
		return -1;
	if (f4 > 255)
		return -1;
	if (f5 < f4 || f5 > 255)
		return -1;

	*begin = (f1 << 24) | (f2 << 16) | (f3 << 8) | f4;
	*end = (f1 << 24) | (f2 << 16) | (f3 << 8) | f5;

	return 0;
}

static int add_range(struct ippool_t *p, struct list_head *list, const char *name, void (*generate)(struct ippool_t *))
{
	uint32_t i,startip, endip;
	struct ipaddr_t *ip;

	if (parse1(name, &startip, &endip)) {
		if (parse2(name, &startip, &endip)) {
			log_error("ippool: cann't parse '%s'\n", name);
			return -1;
		}
	}

	for (i = startip; i <= endip; i++) {
		ip = malloc(sizeof(*ip));
		ip->addr = htonl(i);
		list_add_tail(&ip->entry, list);
		cnt++;
	}

	p->startip = startip;
	p->endip = endip;
	p->generate = generate;

	return 0;
}

static uint8_t get_random()
{
	static uint8_t buf[128];
	static int pos = 0;
	int r;

	if (pos == 0)
		read(urandom_fd, buf, 128);

	r = buf[pos++];

	if (pos == 128)
		pos = 0;

	return r;
}

static void generate_pool_p2p(struct ippool_t *p)
{
	struct ippool_item_t *it;
	struct ipaddr_t *addr = NULL;
	struct ipaddr_t *peer_addr;
	struct list_head *pos = NULL, *pos1 = p->tunnel_list.next, *pos2 = p->tunnel_list.prev;
	uint8_t r, t = 0;

	while (1) {
		if (list_empty(&p->tunnel_list))
			break;
		else {
			if (conf_shuffle) {
				if (pos1 == &p->tunnel_list)
					pos1 = pos1->next;

				if (pos2 == &p->tunnel_list)
					pos2 = pos2->prev;

				if (t++ < 10)
					r = get_random();
				else
					r = get_random()%64;

				if (r < 32)
					pos = pos1;
				else if (r < 64)
					pos = pos2;

				pos1 = pos1->next;
				pos2 = pos2->prev;

				if (r >= 64)
					continue;

				peer_addr = list_entry(pos, typeof(*peer_addr), entry);
				if (pos == pos1)
					pos1 = pos1->next;

				if (pos == pos2)
					pos2 = pos2->prev;

				list_del(&peer_addr->entry);
				t = 0;
			} else {
				peer_addr = list_entry(p->tunnel_list.next, typeof(*peer_addr), entry);
				list_del(&peer_addr->entry);
			}
		}

		if (!conf_gw_ip_address) {
			if (list_empty(&p->gw_list)) {
				free(peer_addr);
				break;
			} else {
				addr = list_entry(p->gw_list.next, typeof(*addr), entry);
				list_del(&addr->entry);
			}
		} else if (conf_gw_ip_address == peer_addr->addr) {
			free(peer_addr);
			continue;
		}

		it = malloc(sizeof(*it));
		if (!it) {
			fprintf(stderr, "ippool: out of memory\n");
			free(peer_addr);
			if (!conf_gw_ip_address)
				free(addr);
			break;
		}

		memset(it, 0, sizeof(*it));
		it->pool = p;
		it->it.owner = &ipdb;
		if (conf_gw_ip_address)
			it->it.addr = conf_gw_ip_address;
		else
			it->it.addr = addr->addr;

		it->it.peer_addr = peer_addr->addr;

		list_add_tail(&it->entry, &p->items);

		free(peer_addr);
		if (!conf_gw_ip_address)
			free(addr);
	}
}

static void generate_pool_net30(struct ippool_t *p)
{
	struct ippool_item_t *it;
	struct ipaddr_t *addr[4];
	int i;

	while (1) {
		memset(addr, 0, sizeof(addr));

		for (i = 0; i < 4; i++) {
			if (list_empty(&p->tunnel_list))
				break;

			addr[i] = list_entry(p->tunnel_list.next, typeof(*addr[i]), entry);
			list_del(&addr[i]->entry);
		}

		if (!addr[2])
			break;


		it = malloc(sizeof(*it));
		if (!it) {
			log_emerg("ippool: out of memory\n");
			break;
		}

		memset(it, 0, sizeof(*it));
		it->pool = p;
		it->it.owner = &ipdb;
		it->it.addr = addr[1]->addr;
		it->it.peer_addr = addr[2]->addr;

		list_add_tail(&it->entry, &p->items);

		for (i = 0; i < 4; i++) {
			if (addr[i])
				free(addr[i]);
		}
	}

	for (i = 0; i < 4; i++) {
		if (addr[i])
			free(addr[i]);
	}
}


static struct ipv4db_item_t *get_ip(struct ap_session *ses)
{
	struct ippool_item_t *it;
	struct ippool_t *pool, *start;

	if (ses->ipv4_pool_name)
		pool = find_pool(ses->ipv4_pool_name, 0);
	else
		pool = def_pool;

	if (!pool)
		return NULL;

	start = pool;
	do {
		spin_lock(&pool->lock);
		if (!list_empty(&pool->items)) {
			it = list_entry(pool->items.next, typeof(*it), entry);
			list_del(&it->entry);
			list_add_tail(&it->entry, &pool->used);
		} else
			it = NULL;
		spin_unlock(&pool->lock);

		if (it) {
			if (ses->ctrl->ppp)
				it->it.addr = conf_gw_ip_address;
			else
				it->it.addr = 0;

			it->it.mask = 0;

			return &it->it;
		}

		pool = pool->next;
	} while (pool && pool != start);

	return NULL;
}

static void put_ip(struct ap_session *ses, struct ipv4db_item_t *it)
{
	struct ippool_item_t *pit = container_of(it, typeof(*pit), it);
	struct ippool_t *p = pit->pool;
	struct ippool_item_t *r;

	spin_lock(&p->lock);
	list_del(&pit->entry);

	r = pit->replacement;
	pit->replacement = NULL;

	/*
	 * A reload may have taken this address out of the pool while the
	 * session was still using it. The session was left alone; the address
	 * simply leaves the pool now instead of being handed out again.
	 */
	if (pit->stale || p->dead) {
		spin_unlock(&p->lock);
		free(pit);
	} else {
		list_add_tail(&pit->entry, &p->items);
		spin_unlock(&p->lock);
	}

	if (r) {
		p = r->pool;
		spin_lock(&p->lock);
		if (p->dead) {
			spin_unlock(&p->lock);
			free(r);
		} else {
			list_add_tail(&r->entry, &p->items);
			spin_unlock(&p->lock);
		}
	}
}

static struct ipdb_t ipdb = {
	.get_ipv4 = get_ip,
	.put_ipv4 = put_ip,
};

#ifdef USE_BACKUP
static void put_ip_b(struct ap_session *ses, struct ipv4db_item_t *it)
{
	_free(it);
}

static struct ipdb_t ipdb_b = {
	.put_ipv4 = put_ip_b,
};

static int session_save(struct ap_session *ses, struct backup_mod *m)
{
	if (!ses->ipv4 || ses->ipv4->owner != &ipdb)
		return -2;

	return 0;
}

static int session_restore(struct ap_session *ses, struct backup_mod *m)
{
	struct backup_tag *tag;
	in_addr_t addr = 0, peer_addr;
	struct ippool_t *p;
	struct ippool_item_t *it, *it0 = NULL;

	m = backup_find_mod(m->data, MODID_COMMON);

	list_for_each_entry(tag, &m->tag_list, entry) {
		switch (tag->id) {
			case SES_TAG_IPV4_ADDR:
				addr = *(in_addr_t *)tag->data;
				break;
			case SES_TAG_IPV4_PEER_ADDR:
				peer_addr = *(in_addr_t *)tag->data;
				break;
		}
	}

	spin_lock(&def_pool->lock);
	list_for_each_entry(it, &def_pool->items, entry) {
		if (peer_addr == it->it.peer_addr && addr == it->it.addr) {
			list_del(&it->entry);
			list_add_tail(&it->entry, &def_pool->used);
			it0 = it;
			break;
		}
	}
	spin_unlock(&def_pool->lock);

	if (!it0) {
		list_for_each_entry(p, &pool_list, entry) {
			spin_lock(&p->lock);
			list_for_each_entry(it, &p->items, entry) {
				if (peer_addr == it->it.peer_addr && addr == it->it.addr) {
					list_del(&it->entry);
					list_add_tail(&it->entry, &p->used);
					it0 = it;
					break;
				}
			}
			spin_unlock(&p->lock);
			if (it0)
				break;
		}
	}

	/*
	 * An address no pool offers still has to be visible to a reload, or
	 * the reload could hand it out a second time. Track it as a stale
	 * lease of the default pool; put_ip() frees it on release.
	 */
	if (!it0) {
		it0 = malloc(sizeof(*it0));
		if (it0) {
			memset(it0, 0, sizeof(*it0));
			it0->pool = def_pool;
			it0->stale = 1;
			it0->it.owner = &ipdb;
			it0->it.addr = addr;
			it0->it.peer_addr = peer_addr;
			spin_lock(&def_pool->lock);
			list_add_tail(&it0->entry, &def_pool->used);
			spin_unlock(&def_pool->lock);
		}
	}

	if (it0)
		ses->ipv4 = &it0->it;
	else {
		ses->ipv4 = _malloc(sizeof(*ses->ipv4));
		memset(ses->ipv4, 0, sizeof(*ses->ipv4));
		ses->ipv4->addr = addr;
		ses->ipv4->peer_addr = peer_addr;
		ses->ipv4->owner = &ipdb_b;
	}

	return 0;
}

static struct backup_module backup_mod = {
	.id = MODID_IPPOOL,
	.save = session_save,
	.restore = session_restore,
};
#endif

#ifdef RADIUS
static int parse_attr(struct ap_session *ses, struct rad_attr_t *attr)
{
	if (conf_vendor == 9) {
		/* VENDOR_Cisco */
		if (attr->len > sizeof("ip:addr-pool=") && memcmp(attr->val.string, "ip:addr-pool=", sizeof("ip:addr-pool=") - 1) == 0) {
			if (ses->ipv4_pool_name)
				_free(ses->ipv4_pool_name);
			ses->ipv4_pool_name = _strdup(attr->val.string + sizeof("ip:addr-pool=") - 1);
		}
	} else {
		if (ses->ipv4_pool_name)
			_free(ses->ipv4_pool_name);

		ses->ipv4_pool_name = _strdup(attr->val.string);
	}

	return 0;
}

static void ev_radius_access_accept(struct ev_radius_t *ev)
{
	struct rad_attr_t *attr;

	list_for_each_entry(attr, &ev->reply->attrs, entry) {
		if (attr->attr->type != ATTR_TYPE_STRING)
			continue;
		if (attr->vendor && attr->vendor->id != conf_vendor)
			continue;
		if (!attr->vendor && conf_vendor)
			continue;
		if (attr->attr->id != conf_attr)
			continue;
		parse_attr(ev->ses, attr);
	}
}

static int parse_attr_opt(const char *opt)
{
	struct rad_dict_attr_t *attr;
	struct rad_dict_vendor_t *vendor;

	if (conf_vendor)
		vendor = rad_dict_find_vendor_id(conf_vendor);
	else
		vendor = NULL;

	if (conf_vendor) {
		if (vendor)
			attr = rad_dict_find_vendor_attr(vendor, opt);
		else
			attr = NULL;
	}else
		attr = rad_dict_find_attr(opt);

	if (attr)
		return attr->id;

	return atoi(opt);
}

static int parse_vendor_opt(const char *opt)
{
	struct rad_dict_vendor_t *vendor;

	vendor = rad_dict_find_vendor_name(opt);
	if (vendor)
		return vendor->id;

	return atoi(opt);
}
#endif

static int parse_options(const char *opt, struct ippool_t **pool, generate_func *generate, struct ippool_t **next)
{
	char *name, *ptr;

	name = strstr(opt, ",name=");
	if (name) {
		name += sizeof(",name=") - 1;
		ptr = strchrnul(name, ',');
		name = _strndup(name, ptr - name);
		if (!name)
			return -1;
		*pool = find_pool(name, 1);
	} else if ((name = strchr(opt, ',')) && !strchr(name + 1, '=')) {
		name = _strdup(name + 1);
		if (!name)
			return -1;
		*pool = find_pool(name, 1);
	} else
		*pool = def_pool;

	name = strstr(opt, ",allocator=");
	if (name) {
		name += sizeof(",allocator=") - 1;
		ptr = strchrnul(name, ',');
		name = strncpy(alloca(ptr - name + 1), name, ptr - name + 1);
		if (strcmp(name, "p2p") == 0)
			*generate = generate_pool_p2p;
		else if (strcmp(name, "net30") == 0)
			*generate = generate_pool_net30;
		else {
			log_error("ipool: '%s': unknown allocator\n", opt);
			return -1;
		}
	} else
		*generate = generate_pool_p2p;

	name = strstr(opt, ",next=");
	if (name) {
		name += sizeof(",next=") - 1;
		ptr = strchrnul(name, ',');
		name = strncpy(alloca(ptr - name + 1), name, ptr - name + 1);
		*next = find_pool(name, 0);
		if (!*next) {
			name = _strdup(name);
			if (!name)
				return -1;
			*next = find_pool(name, 1);
		}
	} else
		*next = NULL;

	return 0;
}

static void ippool_init1(void)
{
	ipdb_register(&ipdb);
}

/*
 * Build pool_list and def_pool from the [ip-pool] section. Only ever
 * appends to the (empty) globals, so it can be re-run against a fresh set
 * of pools on reload. Unparseable options are logged and skipped rather
 * than being fatal, so this cannot fail as a whole. A missing section
 * yields an empty default pool.
 */
static void build_pools(void)
{
	struct conf_sect_t *s = conf_get_section("ip-pool");
	struct conf_option_t *opt;
	struct ippool_t *pool, *next;
	generate_func generate;

	def_pool = create_pool(NULL);

	if (!s)
		return;

	list_for_each_entry(opt, &s->items, entry) {
#ifdef RADIUS
		if (triton_module_loaded("radius")) {
			if (!strcmp(opt->name, "vendor")) {
				conf_vendor = parse_vendor_opt(opt->val);
				continue;
			} else if (!strcmp(opt->name, "attr")) {
				conf_attr = parse_attr_opt(opt->val);
				continue;
			}
		}
#endif
		if (!strcmp(opt->name, "gw-ip-address"))
			parse_gw_ip_address(opt->val);
		else if (!strcmp(opt->name, "shuffle"))
			conf_shuffle = atoi(opt->val);
		else {
			if (parse_options(opt->raw, &pool, &generate, &next)) {
				log_error("ippool: failed to parse '%s'\n", opt->raw);
				continue;
			}

			if (!strcmp(opt->name, "gw")) {
				if (add_range(pool, &pool->gw_list, opt->val, generate))
					continue;
			} else if (!strcmp(opt->name, "tunnel")) {
				if (add_range(pool, &pool->tunnel_list, opt->val, generate))
					continue;
			} else if (!opt->val || strchr(opt->name, ',')) {
				if (add_range(pool, &pool->tunnel_list, opt->name, generate))
					continue;
			}

			if (next)
				pool->next = next;
		}
	}

	if (def_pool->generate)
		def_pool->generate(def_pool);

	list_for_each_entry(pool, &pool_list, entry) {
		if (pool->generate)
			pool->generate(pool);
		else
			log_warn("ippool: pool '%s' is empty or not defined\n", pool->name);
	}
}

static int cmp_item_addr(const void *a, const void *b)
{
	in_addr_t x = (*(struct ippool_item_t * const *)a)->it.peer_addr;
	in_addr_t y = (*(struct ippool_item_t * const *)b)->it.peer_addr;

	if (ntohl(x) < ntohl(y))
		return -1;
	if (ntohl(x) > ntohl(y))
		return 1;

	return 0;
}

#define FRESH_FREE		1
#define FRESH_REPLACEMENT	2

/*
 * Every address generated by a reload, across all freshly built pools,
 * sorted so that each lease can find its copies in logarithmic time - a
 * /16 pool against a few thousand leases is far too much work to do by
 * walking lists.
 */
struct fresh_t {
	struct ippool_item_t **arr;
	/* FRESH_*: what happens to an address that is currently leased */
	char *taken;
	unsigned int cnt;
};

static unsigned int fresh_add_pool(struct ippool_t *p,
				   struct ippool_item_t **arr)
{
	struct ippool_item_t *it;
	unsigned int n = 0;

	list_for_each_entry(it, &p->items, entry) {
		if (arr)
			arr[n] = it;
		n++;
	}

	return n;
}

static int fresh_build(struct fresh_t *f)
{
	struct ippool_t *p;
	unsigned int n;

	f->arr = NULL;
	f->taken = NULL;

	n = fresh_add_pool(def_pool, NULL);
	list_for_each_entry(p, &pool_list, entry)
		n += fresh_add_pool(p, NULL);

	f->cnt = n;
	if (!n)
		return 0;

	f->arr = malloc(n * sizeof(*f->arr));
	f->taken = calloc(n, 1);
	if (!f->arr || !f->taken) {
		free(f->arr);
		free(f->taken);
		return -1;
	}

	n = fresh_add_pool(def_pool, f->arr);
	list_for_each_entry(p, &pool_list, entry)
		n += fresh_add_pool(p, f->arr + n);

	qsort(f->arr, n, sizeof(*f->arr), cmp_item_addr);

	return 0;
}

/* Index of the first copy of addr, or f->cnt if there is none */
static unsigned int fresh_find(const struct fresh_t *f, in_addr_t addr)
{
	unsigned int lo = 0, hi = f->cnt;
	uint32_t key = ntohl(addr);

	while (lo < hi) {
		unsigned int mid = lo + (hi - lo) / 2;

		if (ntohl(f->arr[mid]->it.peer_addr) < key)
			lo = mid + 1;
		else
			hi = mid;
	}

	if (lo < f->cnt && f->arr[lo]->it.peer_addr == addr)
		return lo;

	return f->cnt;
}

/*
 * Take every freshly generated copy of the addresses leased out of pool
 * o, so that a reload can never hand out an address twice.
 *
 * A lease survives as-is only if o is still configured to offer its
 * address; otherwise it is marked stale, and put_ip() frees it when the
 * session ends - the session itself is never disturbed. A copy generated
 * by a different pool, which is what a rename or a moved range produces,
 * is kept aside as the lease's replacement and handed to that pool on
 * release, so the address is not lost to it until the next reload.
 *
 * Duplicates - which overlapping ranges can produce - are all taken, so
 * an address that is currently leased cannot be left on a free list.
 */
static void fresh_claim_leases(struct fresh_t *f, struct ippool_t *o)
{
	struct ippool_item_t *it, *r;
	unsigned int i;
	int own;

	spin_lock(&o->lock);

	list_for_each_entry(it, &o->used, entry) {
		own = 0;

		for (i = fresh_find(f, it->it.peer_addr);
		     i < f->cnt && f->arr[i]->it.peer_addr == it->it.peer_addr;
		     i++) {
			if (f->taken[i])
				continue;

			r = f->arr[i];
			if (r->pool->final == o) {
				f->taken[i] = FRESH_FREE;
				own = 1;
			} else if (!it->replacement) {
				f->taken[i] = FRESH_REPLACEMENT;
				it->replacement = r;
			} else
				f->taken[i] = FRESH_FREE;
		}

		it->stale = !own;
	}

	spin_unlock(&o->lock);
}

/*
 * Unlink the taken copies from the pools they were generated in. Only
 * done once every lease has been seen, since the index refers to them.
 */
static void fresh_release(struct fresh_t *f)
{
	struct ippool_item_t *it;
	unsigned int i;

	for (i = 0; i < f->cnt; i++) {
		it = f->arr[i];

		switch (f->taken[i]) {
		case FRESH_FREE:
			list_del(&it->entry);
			free(it);
			break;
		case FRESH_REPLACEMENT:
			list_del(&it->entry);
			it->pool = it->pool->final;
			break;
		}
	}

	free(f->arr);
	free(f->taken);
}

/*
 * Replacements are worked out from scratch on every reload. Dropping the
 * previous ones first also means none of them can point at a pool that
 * this reload retires.
 */
static void drop_replacements(struct ippool_t *p)
{
	struct ippool_item_t *it;

	spin_lock(&p->lock);
	list_for_each_entry(it, &p->used, entry) {
		if (it->replacement) {
			free(it->replacement);
			it->replacement = NULL;
		}
	}
	spin_unlock(&p->lock);
}

/*
 * Hand the addresses of a freshly built pool over to the pool object that
 * already exists under the same name. The existing object has to stay
 * alive: addresses currently leased out point back at it, and they outlive
 * the reload.
 */
static void reconcile_pool(struct ippool_t *o, struct ippool_t *p)
{
	struct ippool_item_t *it;
	struct list_head *pos, *n;

	spin_lock(&o->lock);

	/* the old free list is superseded wholesale */
	list_for_each_safe(pos, n, &o->items) {
		it = list_entry(pos, typeof(*it), entry);
		list_del(&it->entry);
		free(it);
	}

	list_for_each_entry(it, &p->items, entry)
		it->pool = o;
	list_splice_init(&p->items, &o->items);

	o->startip = p->startip;
	o->endip = p->endip;
	o->generate = p->generate;

	spin_unlock(&o->lock);
}

static struct ippool_t *find_pool_in(struct list_head *list, const char *name)
{
	struct ippool_t *p;

	list_for_each_entry(p, list, entry) {
		if (!strcmp(p->name, name))
			return p;
	}

	return NULL;
}

/*
 * Free a pool object whose addresses have already been moved elsewhere.
 * The staging lists have to be drained explicitly: generate_pool_p2p()
 * leaves gw_list untouched when gw-ip-address is set, and stops on the
 * shorter of the two lists otherwise, so they are routinely non-empty.
 */
static void free_pool_shell(struct ippool_t *p)
{
	struct list_head *pos, *n;
	struct ipaddr_t *a;

	list_for_each_safe(pos, n, &p->gw_list) {
		a = list_entry(pos, typeof(*a), entry);
		list_del(&a->entry);
		free(a);
	}

	list_for_each_safe(pos, n, &p->tunnel_list) {
		a = list_entry(pos, typeof(*a), entry);
		list_del(&a->entry);
		free(a);
	}

	if (p->name)
		_free(p->name);
	free(p);
}

/* Free a freshly built pool that is not going to be used */
static void discard_pool(struct ippool_t *p)
{
	struct ippool_item_t *it;
	struct list_head *pos, *n;

	list_for_each_safe(pos, n, &p->items) {
		it = list_entry(pos, typeof(*it), entry);
		list_del(&it->entry);
		free(it);
	}

	free_pool_shell(p);
}

/*
 * Retire a pool that the configuration no longer mentions. Its free
 * addresses go away immediately; the ones still leased are already marked
 * stale, so put_ip() releases them as the sessions end. The object is kept
 * on dead_pools, as those items still point at it, and is reaped by the
 * first reload after its last lease has come back.
 */
static void retire_pool(struct ippool_t *p)
{
	struct ippool_item_t *it;
	struct list_head *pos, *n;

	spin_lock(&p->lock);

	p->dead = 1;
	p->next = NULL;

	list_for_each_safe(pos, n, &p->items) {
		it = list_entry(pos, typeof(*it), entry);
		list_del(&it->entry);
		free(it);
	}

	spin_unlock(&p->lock);

	log_info1("ippool: pool '%s' is no longer configured\n",
		  p->name ? p->name : "<default>");
}

static void ippool_reload(void)
{
	LIST_HEAD(old_pools);
	struct ippool_t *old_def = def_pool;
	in_addr_t old_gw_ip_address = conf_gw_ip_address;
	int old_shuffle = conf_shuffle;
#ifdef RADIUS
	int old_vendor = conf_vendor;
	int old_attr = conf_attr;
#endif
	int old_cnt = cnt;
	struct ippool_t *p, *o;
	struct list_head *pos, *n;
	struct fresh_t fresh;

	/*
	 * Retired pools whose last lease has come back are unreferenced:
	 * put_ip() has freed every item that pointed at them, no live pool
	 * has them in its next= chain, and replacements only ever point at
	 * pools that were live when they were created.
	 */
	list_for_each_safe(pos, n, &dead_pools) {
		o = list_entry(pos, typeof(*o), entry);
		if (!list_empty(&o->used))
			continue;
		list_del(&o->entry);
		free_pool_shell(o);
	}

	/*
	 * Rebuild from scratch rather than trying to work out an incremental
	 * delta: the generate callbacks pair gateway with peer addresses and
	 * group net30 blocks over a whole pool at a time, so the only way to
	 * be sure the result matches the configuration is to run them exactly
	 * as they run at startup. The live pools are moved aside first and
	 * reconciled against the result afterwards.
	 */
	list_replace_init(&pool_list, &old_pools);
	def_pool = NULL;
	cnt = 0;
	/* so that dropping an option restores its default rather than
	 * leaving the previous value in place */
	conf_gw_ip_address = 0;
	conf_shuffle = 0;
#ifdef RADIUS
	conf_vendor = 0;
	conf_attr = 88;
#endif

	build_pools();

	/*
	 * Work out which object each newly built pool resolves to - the
	 * pre-existing one where the name is already known, so that leases
	 * survive, otherwise the new one as-is.
	 */
	def_pool->final = old_def;

	list_for_each_entry(p, &pool_list, entry) {
		o = find_pool_in(&old_pools, p->name);
		p->final = o ? o : p;
	}

	/*
	 * The last step that can fail. Up to here nothing that is in use has
	 * been touched, so the reload can still be abandoned as a whole.
	 */
	if (fresh_build(&fresh)) {
		log_error("ippool: out of memory, keeping the pools currently"
			  " in use\n");

		list_for_each_safe(pos, n, &pool_list) {
			p = list_entry(pos, typeof(*p), entry);
			list_del(&p->entry);
			discard_pool(p);
		}
		discard_pool(def_pool);

		list_replace_init(&old_pools, &pool_list);
		def_pool = old_def;
		cnt = old_cnt;
		conf_gw_ip_address = old_gw_ip_address;
		conf_shuffle = old_shuffle;
#ifdef RADIUS
		conf_vendor = old_vendor;
		conf_attr = old_attr;
#endif
		return;
	}

	/* Re-point the next= chains at the surviving objects. */
	if (def_pool->next)
		old_def->next = def_pool->next->final;
	else
		old_def->next = NULL;

	list_for_each_entry(p, &pool_list, entry) {
		if (p->final != p)
			p->final->next = p->next ? p->next->final : NULL;
		else if (p->next)
			p->next = p->next->final;
	}

	/*
	 * Take every address that somebody is still using out of the newly
	 * built pools, wherever the session got it from - the pool that is
	 * being kept, one that is about to be retired, or one retired by an
	 * earlier reload.
	 */
	drop_replacements(old_def);
	list_for_each_entry(o, &old_pools, entry)
		drop_replacements(o);
	list_for_each_entry(o, &dead_pools, entry)
		drop_replacements(o);

	fresh_claim_leases(&fresh, old_def);
	list_for_each_entry(o, &old_pools, entry)
		fresh_claim_leases(&fresh, o);
	list_for_each_entry(o, &dead_pools, entry)
		fresh_claim_leases(&fresh, o);

	fresh_release(&fresh);

	/* Hand the addresses over and swap the objects in. */
	reconcile_pool(old_def, def_pool);
	free_pool_shell(def_pool);
	def_pool = old_def;

	list_for_each_safe(pos, n, &pool_list) {
		p = list_entry(pos, typeof(*p), entry);
		o = p->final;
		if (o == p)
			continue;

		reconcile_pool(o, p);
		list_del(&o->entry);
		list_replace(&p->entry, &o->entry);
		free_pool_shell(p);
	}

	/* Whatever is left was not mentioned by the new configuration. */
	list_for_each_safe(pos, n, &old_pools) {
		p = list_entry(pos, typeof(*p), entry);
		list_del(&p->entry);
		retire_pool(p);
		list_add_tail(&p->entry, &dead_pools);
	}
}

static void show_pool(void *client, struct ippool_t *p)
{
	struct ippool_item_t *it;
	unsigned int free_cnt = 0, used_cnt = 0;

	spin_lock(&p->lock);
	list_for_each_entry(it, &p->items, entry)
		free_cnt++;
	list_for_each_entry(it, &p->used, entry)
		used_cnt++;
	spin_unlock(&p->lock);

	cli_sendv(client, "  %s: free %u, used %u",
		  p->name ? p->name : "<default>", free_cnt, used_cnt);

	if (p->next && p->next->name)
		cli_sendv(client, ", next %s", p->next->name);

	if (p->dead)
		cli_send(client, " (retired, draining)");

	cli_send(client, "\r\n");
}

static int show_pool_exec(const char *cmd, char * const *fields,
			  int fields_cnt, void *client)
{
	struct ippool_t *p;

	cli_send(client, "ip-pool:\r\n");

	if (def_pool)
		show_pool(client, def_pool);

	list_for_each_entry(p, &pool_list, entry)
		show_pool(client, p);

	list_for_each_entry(p, &dead_pools, entry)
		show_pool(client, p);

	return CLI_CMD_OK;
}

/*
 * Set up even without an [ip-pool] section, so that one added later is
 * picked up by a reload.
 */
static void ippool_init2(void)
{
	build_pools();

#ifdef USE_BACKUP
	backup_register_module(&backup_mod);
#endif

#ifdef RADIUS
	if (triton_module_loaded("radius"))
		triton_event_register_handler(EV_RADIUS_ACCESS_ACCEPT, (triton_event_func)ev_radius_access_accept);
#endif

	cli_register_simple_cmd2(show_pool_exec, NULL, 2, "show", "ippool");

	triton_event_register_handler(EV_CONFIG_RELOAD, (triton_event_func)ippool_reload);
}

DEFINE_INIT(51, ippool_init1);
DEFINE_INIT2(52, ippool_init2);
