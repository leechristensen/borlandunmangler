// BCC32 5.2 RTTI producer used by the disposable internal-kind instrumentation
// in bcc32_source_conformance.rs. Keep this translation unit to one polymorphic
// type so forcing its descriptor payload to the internal `ur` type cannot make
// two otherwise-distinct VIRDEF records collide.

struct Pass23Only {
    virtual ~Pass23Only();
};

Pass23Only::~Pass23Only() {}
