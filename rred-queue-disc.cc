/*
 * RRED (Robust RED) Queue Disc implementation for NS-3
 *
 * Based on: C. Zhang, J. Yin, Z. Cai, W. Chen,
 * "RRED: Robust RED Algorithm to Counter Low-Rate Denial-of-Service Attacks",
 * IEEE Communications Letters, Vol. 14, No. 5, May 2010.
 *
 * Extension: Adaptive RRED (A-RRED) with Jacobson RTT-based adaptive T*
 */

#include "rred-queue-disc.h"

#include "ns3/abort.h"
#include "ns3/double.h"
#include "ns3/drop-tail-queue.h"
#include "ns3/enum.h"
#include "ns3/ipv4-header.h"
#include "ns3/ipv4-queue-disc-item.h"
#include "ns3/log.h"
#include "ns3/simulator.h"
#include "ns3/tcp-header.h"
#include "ns3/udp-header.h"
#include "ns3/uinteger.h"

#include <algorithm>
#include <cmath>
#include <functional>

namespace ns3
{

NS_LOG_COMPONENT_DEFINE("RredQueueDisc");

NS_OBJECT_ENSURE_REGISTERED(RredQueueDisc);

TypeId
RredQueueDisc::GetTypeId()
{
    static TypeId tid =
        TypeId("ns3::RredQueueDisc")
            .SetParent<QueueDisc>()
            .SetGroupName("TrafficControl")
            .AddConstructor<RredQueueDisc>()
            // --- RRED Parameters ---
            .AddAttribute("BloomLevels",
                          "Number of Bloom filter levels (L)",
                          UintegerValue(2),
                          MakeUintegerAccessor(&RredQueueDisc::m_bloomLevels),
                          MakeUintegerChecker<uint32_t>())
            .AddAttribute("BloomBins",
                          "Number of bins per Bloom filter level (N)",
                          UintegerValue(23),
                          MakeUintegerAccessor(&RredQueueDisc::m_bloomBins),
                          MakeUintegerChecker<uint32_t>())
            .AddAttribute("TStar",
                          "Detection window T* in seconds (fixed, used when AdaptiveTStar=false)",
                          DoubleValue(0.01),
                          MakeDoubleAccessor(&RredQueueDisc::m_tStar),
                          MakeDoubleChecker<double>())
            // --- A-RRED Extension Parameters ---
            .AddAttribute("AdaptiveTStar",
                          "True to enable adaptive T* using Jacobson RTT estimation (A-RRED)",
                          BooleanValue(false),
                          MakeBooleanAccessor(&RredQueueDisc::m_adaptiveTStar),
                          MakeBooleanChecker())
            .AddAttribute("JacobsonAlpha",
                          "Alpha multiplier for T* = alpha*SRTT + beta*RTTVAR",
                          DoubleValue(1.0),
                          MakeDoubleAccessor(&RredQueueDisc::m_jacobsonAlpha),
                          MakeDoubleChecker<double>())
            .AddAttribute("JacobsonBeta",
                          "Beta multiplier for T* = alpha*SRTT + beta*RTTVAR",
                          DoubleValue(2.0),
                          MakeDoubleAccessor(&RredQueueDisc::m_jacobsonBeta),
                          MakeDoubleChecker<double>())
            .AddAttribute("TStarMin",
                          "Minimum T* in seconds (A-RRED clamp)",
                          DoubleValue(0.001),
                          MakeDoubleAccessor(&RredQueueDisc::m_tStarMin),
                          MakeDoubleChecker<double>())
            .AddAttribute("TStarMax",
                          "Maximum T* in seconds (A-RRED clamp)",
                          DoubleValue(0.05),
                          MakeDoubleAccessor(&RredQueueDisc::m_tStarMax),
                          MakeDoubleChecker<double>())
            // --- Embedded RED Parameters ---
            .AddAttribute("MeanPktSize",
                          "Average of packet size",
                          UintegerValue(500),
                          MakeUintegerAccessor(&RredQueueDisc::m_meanPktSize),
                          MakeUintegerChecker<uint32_t>())
            .AddAttribute("Wait",
                          "True for waiting between dropped packets",
                          BooleanValue(true),
                          MakeBooleanAccessor(&RredQueueDisc::m_isWait),
                          MakeBooleanChecker())
            .AddAttribute("Gentle",
                          "True to increase dropping probability slowly when average queue "
                          "exceeds maxthresh",
                          BooleanValue(true),
                          MakeBooleanAccessor(&RredQueueDisc::m_isGentle),
                          MakeBooleanChecker())
            .AddAttribute("MinTh",
                          "Minimum average length threshold in packets/bytes",
                          DoubleValue(5),
                          MakeDoubleAccessor(&RredQueueDisc::m_minTh),
                          MakeDoubleChecker<double>())
            .AddAttribute("MaxTh",
                          "Maximum average length threshold in packets/bytes",
                          DoubleValue(15),
                          MakeDoubleAccessor(&RredQueueDisc::m_maxTh),
                          MakeDoubleChecker<double>())
            .AddAttribute("MaxSize",
                          "The maximum number of packets accepted by this queue disc",
                          QueueSizeValue(QueueSize("50p")),
                          MakeQueueSizeAccessor(&QueueDisc::SetMaxSize, &QueueDisc::GetMaxSize),
                          MakeQueueSizeChecker())
            .AddAttribute("QW",
                          "Queue weight related to the exponential weighted moving average (EWMA)",
                          DoubleValue(0.002),
                          MakeDoubleAccessor(&RredQueueDisc::m_qW),
                          MakeDoubleChecker<double>())
            .AddAttribute("LInterm",
                          "The maximum probability of dropping a packet",
                          DoubleValue(50),
                          MakeDoubleAccessor(&RredQueueDisc::m_lInterm),
                          MakeDoubleChecker<double>())
            .AddAttribute("LinkBandwidth",
                          "The RED link bandwidth",
                          DataRateValue(DataRate("1.5Mbps")),
                          MakeDataRateAccessor(&RredQueueDisc::m_linkBandwidth),
                          MakeDataRateChecker())
            .AddAttribute("LinkDelay",
                          "The RED link delay",
                          TimeValue(MilliSeconds(20)),
                          MakeTimeAccessor(&RredQueueDisc::m_linkDelay),
                          MakeTimeChecker())
            .AddAttribute("UseEcn",
                          "True to use ECN (packets are marked instead of being dropped)",
                          BooleanValue(false),
                          MakeBooleanAccessor(&RredQueueDisc::m_useEcn),
                          MakeBooleanChecker())
            .AddAttribute("UseHardDrop",
                          "True to always drop packets above max threshold",
                          BooleanValue(true),
                          MakeBooleanAccessor(&RredQueueDisc::m_useHardDrop),
                          MakeBooleanChecker());

    return tid;
}

RredQueueDisc::RredQueueDisc()
    : QueueDisc(QueueDiscSizePolicy::SINGLE_INTERNAL_QUEUE)
{
    NS_LOG_FUNCTION(this);
    m_uv = CreateObject<UniformRandomVariable>();
}

RredQueueDisc::~RredQueueDisc()
{
    NS_LOG_FUNCTION(this);
}

void
RredQueueDisc::DoDispose()
{
    NS_LOG_FUNCTION(this);
    m_uv = nullptr;
    m_flowTable.clear();
    m_bloomFilter.clear();
    QueueDisc::DoDispose();
}

int64_t
RredQueueDisc::AssignStreams(int64_t stream)
{
    NS_LOG_FUNCTION(this << stream);
    m_uv->SetStream(stream);
    return 1;
}

// ============================================================================
// Flow Hashing and Bloom Filter
// ============================================================================

uint32_t
RredQueueDisc::FlowHash(Ptr<QueueDiscItem> item)
{
    // Extract 5-tuple from packet for flow identification
    Ptr<const Ipv4QueueDiscItem> ipv4Item = DynamicCast<const Ipv4QueueDiscItem>(item);
    if (!ipv4Item)
    {
        // Fallback: use a simple hash of the packet address
        return std::hash<uint64_t>{}(item->GetPacket()->GetUid()) % (m_bloomBins * m_bloomLevels);
    }

    Ipv4Header ipv4Header = ipv4Item->GetHeader();
    uint32_t srcIp = ipv4Header.GetSource().Get();
    uint32_t dstIp = ipv4Header.GetDestination().Get();
    uint8_t protocol = ipv4Header.GetProtocol();

    uint16_t srcPort = 0;
    uint16_t dstPort = 0;

    Ptr<Packet> pktCopy = item->GetPacket()->Copy();

    if (protocol == 6) // TCP
    {
        TcpHeader tcpHeader;
        pktCopy->PeekHeader(tcpHeader);
        srcPort = tcpHeader.GetSourcePort();
        dstPort = tcpHeader.GetDestinationPort();
    }
    else if (protocol == 17) // UDP
    {
        UdpHeader udpHeader;
        pktCopy->PeekHeader(udpHeader);
        srcPort = udpHeader.GetSourcePort();
        dstPort = udpHeader.GetDestinationPort();
    }

    // Simple hash combining 5-tuple fields
    uint64_t hashVal = 0;
    hashVal ^= std::hash<uint32_t>{}(srcIp) + 0x9e3779b9 + (hashVal << 6) + (hashVal >> 2);
    hashVal ^= std::hash<uint32_t>{}(dstIp) + 0x9e3779b9 + (hashVal << 6) + (hashVal >> 2);
    hashVal ^= std::hash<uint16_t>{}(srcPort) + 0x9e3779b9 + (hashVal << 6) + (hashVal >> 2);
    hashVal ^= std::hash<uint16_t>{}(dstPort) + 0x9e3779b9 + (hashVal << 6) + (hashVal >> 2);
    hashVal ^= std::hash<uint8_t>{}(protocol) + 0x9e3779b9 + (hashVal << 6) + (hashVal >> 2);

    return static_cast<uint32_t>(hashVal);
}

uint32_t
RredQueueDisc::GetBloomBin(uint32_t flowHash, uint32_t level)
{
    // Each level uses a different hash function (different seed offset)
    uint64_t h = flowHash;
    h ^= std::hash<uint32_t>{}(level + 1) + 0x9e3779b9 + (h << 6) + (h >> 2);
    return static_cast<uint32_t>(h % m_bloomBins);
}

void
RredQueueDisc::UpdateBloomFilter(uint32_t flowHash, int increment)
{
    for (uint32_t level = 0; level < m_bloomLevels; level++)
    {
        uint32_t bin = GetBloomBin(flowHash, level);
        m_bloomFilter[level][bin] += increment;
        // Clamp local indicator to [-1, 10] as per the paper
        m_bloomFilter[level][bin] = std::max(-1, std::min(10, m_bloomFilter[level][bin]));
    }
}

double
RredQueueDisc::GetFlowIndicator(uint32_t flowHash)
{
    double maxIndicator = -1;
    for (uint32_t level = 0; level < m_bloomLevels; level++)
    {
        uint32_t bin = GetBloomBin(flowHash, level);
        if (m_bloomFilter[level][bin] > maxIndicator)
        {
            maxIndicator = m_bloomFilter[level][bin];
        }
    }
    return maxIndicator;
}

// ============================================================================
// A-RRED: Adaptive T* via Jacobson's RTT Estimation
// ============================================================================

void
RredQueueDisc::UpdateAdaptiveTStar(uint32_t flowHash, Time arrivalTime)
{
    if (!m_adaptiveTStar)
    {
        return;
    }

    RredFlowInfo& flow = m_flowTable[flowHash];

    if (flow.lastArrival > Seconds(0))
    {
        // Compute inter-arrival time as a rough RTT proxy at the router
        double sample = (arrivalTime - flow.lastArrival).GetSeconds();

        // Only use reasonable samples (filter out very large gaps)
        if (sample > 0 && sample < 2.0)
        {
            if (!flow.srttInitialized)
            {
                // First sample: initialize per RFC 6298
                flow.srtt = sample;
                flow.rttvar = sample / 2.0;
                flow.srttInitialized = true;
            }
            else
            {
                // Jacobson's algorithm (RFC 6298):
                // RTTVAR = (1 - beta_j) * RTTVAR + beta_j * |SRTT - R|
                // SRTT   = (1 - alpha_j) * SRTT + alpha_j * R
                // where alpha_j = 1/8, beta_j = 1/4
                double alphaJ = 0.125;
                double betaJ = 0.25;
                flow.rttvar = (1.0 - betaJ) * flow.rttvar + betaJ * std::abs(flow.srtt - sample);
                flow.srtt = (1.0 - alphaJ) * flow.srtt + alphaJ * sample;
            }

            // Compute adaptive T* = alpha * SRTT + beta * RTTVAR
            flow.adaptiveTStar = m_jacobsonAlpha * flow.srtt + m_jacobsonBeta * flow.rttvar;

            // Clamp to [T*_min, T*_max]
            flow.adaptiveTStar = std::max(m_tStarMin, std::min(m_tStarMax, flow.adaptiveTStar));
        }
    }

    flow.lastArrival = arrivalTime;
}

Time
RredQueueDisc::GetTStar(uint32_t flowHash)
{
    if (m_adaptiveTStar)
    {
        auto it = m_flowTable.find(flowHash);
        if (it != m_flowTable.end() && it->second.srttInitialized)
        {
            return Seconds(it->second.adaptiveTStar);
        }
    }
    // Fall back to fixed T*
    return Seconds(m_tStar);
}

// ============================================================================
// RRED Main Enqueue Logic (Fig. 3 pseudocode from the paper)
// ============================================================================

bool
RredQueueDisc::DoEnqueue(Ptr<QueueDiscItem> item)
{
    NS_LOG_FUNCTION(this << item);

    // Step 1: Compute flow hash
    uint32_t f = FlowHash(item);
    Time now = Simulator::Now();

    // Ensure flow entry exists
    if (m_flowTable.find(f) == m_flowTable.end())
    {
        m_flowTable[f] = RredFlowInfo();
    }

    // A-RRED: Update adaptive T* estimate
    UpdateAdaptiveTStar(f, now);

    RredFlowInfo& flow = m_flowTable[f];

    // Step 2: T_max = MAX(Flow[f].T1, T2)
    Time Tmax = std::max(flow.T1, m_T2);

    // Step 3: Get the detection window T*
    Time tStar = GetTStar(f);

    // Step 4: Detection — is arrival time in [T_max, T_max + T*]?
    if (now >= Tmax && now <= Tmax + tStar)
    {
        // Suspected attack packet — reduce local indicators (line 4 in pseudocode)
        UpdateBloomFilter(f, -1);
        NS_LOG_DEBUG("RRED: Packet suspected as attack (flow="
                     << f << ", now=" << now.GetSeconds() << ", Tmax=" << Tmax.GetSeconds()
                     << ", T*=" << tStar.GetSeconds() << ")");
    }
    else
    {
        // Normal packet — increase local indicators (line 6 in pseudocode)
        UpdateBloomFilter(f, 1);
    }

    // Step 5: Flow[f].I = maximum of local indicators from bins of f (line 8)
    flow.indicator = GetFlowIndicator(f);

    // Step 6: Decision based on indicator
    if (flow.indicator >= 0)
    {
        // Pass to RED block (line 10)
        bool enqueued = RedEnqueue(item);

        if (!enqueued)
        {
            // RED dropped the packet — update T2 (line 12)
            m_T2 = now;
        }

        return enqueued;
    }
    else
    {
        // Suspected attacker — drop the packet (lines 15-16)
        flow.T1 = now;
        NS_LOG_DEBUG("RRED: Dropping attack packet (flow=" << f << ", indicator=" << flow.indicator
                                                           << ")");
        DropBeforeEnqueue(item, RRED_ATTACK_DROP);
        return false;
    }
}

// ============================================================================
// Embedded RED Algorithm
// ============================================================================

bool
RredQueueDisc::RedEnqueue(Ptr<QueueDiscItem> item)
{
    NS_LOG_FUNCTION(this << item);

    uint32_t nQueued = GetInternalQueue(0)->GetCurrentSize().GetValue();

    // Simulate number of packets arrival during idle period
    uint32_t m = 0;

    if (m_idle == 1)
    {
        NS_LOG_DEBUG("RRED/RED: Queue is idle.");
        Time now = Simulator::Now();

        if (m_cautious == 3)
        {
            double ptc = m_ptc * m_meanPktSize / m_meanPktSize; // idlePktSize = meanPktSize
            m = uint32_t(ptc * (now - m_idleTime).GetSeconds());
        }
        else
        {
            m = uint32_t(m_ptc * (now - m_idleTime).GetSeconds());
        }

        m_idle = 0;
    }

    m_qAvg = Estimator(nQueued, m + 1, m_qAvg, m_qW);

    NS_LOG_DEBUG("\t bytesInQueue  " << GetInternalQueue(0)->GetNBytes() << "\tQavg " << m_qAvg);
    NS_LOG_DEBUG("\t packetsInQueue  " << GetInternalQueue(0)->GetNPackets() << "\tQavg "
                                       << m_qAvg);

    m_count++;
    m_countBytes += item->GetSize();

    uint32_t dropType = 0; // DTYPE_NONE = 0

    if (m_qAvg >= m_minTh && nQueued > 1)
    {
        if ((!m_isGentle && m_qAvg >= m_maxTh) || (m_isGentle && m_qAvg >= 2 * m_maxTh))
        {
            NS_LOG_DEBUG("RRED/RED: FORCED DROP");
            dropType = 2; // DTYPE_FORCED
        }
        else if (m_old == 0)
        {
            m_count = 1;
            m_countBytes = item->GetSize();
            m_old = 1;
        }
        else if (DropEarly(item, nQueued))
        {
            NS_LOG_LOGIC("DropEarly returns 1");
            dropType = 1; // DTYPE_UNFORCED
        }
    }
    else
    {
        m_vProb = 0.0;
        m_old = 0;
    }

    if (dropType == 1) // DTYPE_UNFORCED
    {
        if (!m_useEcn || !Mark(item, UNFORCED_DROP))
        {
            NS_LOG_DEBUG("\t Dropping due to Prob Mark " << m_qAvg);
            DropBeforeEnqueue(item, UNFORCED_DROP);
            return false;
        }
        NS_LOG_DEBUG("\t Marking due to Prob Mark " << m_qAvg);
    }
    else if (dropType == 2) // DTYPE_FORCED
    {
        if (m_useHardDrop || !m_useEcn || !Mark(item, FORCED_DROP))
        {
            NS_LOG_DEBUG("\t Dropping due to Hard Mark " << m_qAvg);
            DropBeforeEnqueue(item, FORCED_DROP);
            m_count = 0;
            m_countBytes = 0;
            return false;
        }
        NS_LOG_DEBUG("\t Marking due to Hard Mark " << m_qAvg);
    }

    bool retval = GetInternalQueue(0)->Enqueue(item);

    NS_LOG_LOGIC("Number packets " << GetInternalQueue(0)->GetNPackets());
    NS_LOG_LOGIC("Number bytes " << GetInternalQueue(0)->GetNBytes());

    return retval;
}

double
RredQueueDisc::Estimator(uint32_t nQueued, uint32_t m, double qAvg, double qW)
{
    NS_LOG_FUNCTION(this << nQueued << m << qAvg << qW);

    double newAve = qAvg * std::pow(1.0 - qW, m);
    newAve += qW * nQueued;

    return newAve;
}

bool
RredQueueDisc::DropEarly(Ptr<QueueDiscItem> item, uint32_t qSize)
{
    NS_LOG_FUNCTION(this << item << qSize);

    double prob1 = CalculatePNew();
    m_vProb = ModifyP(prob1, item->GetSize());

    double u = m_uv->GetValue();

    if (u <= m_vProb)
    {
        NS_LOG_LOGIC("u <= m_vProb; u " << u << "; m_vProb " << m_vProb);
        m_count = 0;
        m_countBytes = 0;
        return true; // drop
    }

    return false; // no drop
}

double
RredQueueDisc::CalculatePNew()
{
    NS_LOG_FUNCTION(this);
    double p;

    if (m_isGentle && m_qAvg >= m_maxTh)
    {
        p = m_vC * m_qAvg + m_vD;
    }
    else if (!m_isGentle && m_qAvg >= m_maxTh)
    {
        p = 1.0;
    }
    else
    {
        p = m_vA * m_qAvg + m_vB;
        p *= m_curMaxP;
    }

    if (p > 1.0)
    {
        p = 1.0;
    }

    return p;
}

double
RredQueueDisc::ModifyP(double p, uint32_t size)
{
    NS_LOG_FUNCTION(this << p << size);
    auto count1 = (double)m_count;

    if (GetMaxSize().GetUnit() == QueueSizeUnit::BYTES)
    {
        count1 = (double)(m_countBytes / m_meanPktSize);
    }

    if (m_isWait)
    {
        if (count1 * p < 1.0)
        {
            p = 0.0;
        }
        else if (count1 * p < 2.0)
        {
            p /= (2.0 - count1 * p);
        }
        else
        {
            p = 1.0;
        }
    }
    else
    {
        if (count1 * p < 1.0)
        {
            p /= (1.0 - count1 * p);
        }
        else
        {
            p = 1.0;
        }
    }

    if ((GetMaxSize().GetUnit() == QueueSizeUnit::BYTES) && (p < 1.0))
    {
        p = (p * size) / m_meanPktSize;
    }

    if (p > 1.0)
    {
        p = 1.0;
    }

    return p;
}

// ============================================================================
// Dequeue, Peek, CheckConfig, InitializeParams
// ============================================================================

Ptr<QueueDiscItem>
RredQueueDisc::DoDequeue()
{
    NS_LOG_FUNCTION(this);

    if (GetInternalQueue(0)->IsEmpty())
    {
        NS_LOG_LOGIC("Queue empty");
        m_idle = 1;
        m_idleTime = Simulator::Now();
        return nullptr;
    }
    else
    {
        m_idle = 0;
        Ptr<QueueDiscItem> item = GetInternalQueue(0)->Dequeue();
        NS_LOG_LOGIC("Popped " << item);
        NS_LOG_LOGIC("Number packets " << GetInternalQueue(0)->GetNPackets());
        NS_LOG_LOGIC("Number bytes " << GetInternalQueue(0)->GetNBytes());
        return item;
    }
}

Ptr<const QueueDiscItem>
RredQueueDisc::DoPeek()
{
    NS_LOG_FUNCTION(this);
    if (GetInternalQueue(0)->IsEmpty())
    {
        NS_LOG_LOGIC("Queue empty");
        return nullptr;
    }

    Ptr<const QueueDiscItem> item = GetInternalQueue(0)->Peek();
    NS_LOG_LOGIC("Number packets " << GetInternalQueue(0)->GetNPackets());
    NS_LOG_LOGIC("Number bytes " << GetInternalQueue(0)->GetNBytes());
    return item;
}

bool
RredQueueDisc::CheckConfig()
{
    NS_LOG_FUNCTION(this);

    if (GetNQueueDiscClasses() > 0)
    {
        NS_LOG_ERROR("RredQueueDisc cannot have classes");
        return false;
    }

    if (GetNPacketFilters() > 0)
    {
        NS_LOG_ERROR("RredQueueDisc cannot have packet filters");
        return false;
    }

    if (GetNInternalQueues() == 0)
    {
        // Add a DropTail queue
        AddInternalQueue(
            CreateObjectWithAttributes<DropTailQueue<QueueDiscItem>>("MaxSize",
                                                                     QueueSizeValue(GetMaxSize())));
    }

    if (GetNInternalQueues() != 1)
    {
        NS_LOG_ERROR("RredQueueDisc needs 1 internal queue");
        return false;
    }

    return true;
}

void
RredQueueDisc::InitializeParams()
{
    NS_LOG_FUNCTION(this);
    NS_LOG_INFO("Initializing RRED params.");

    // Initialize Bloom filter
    m_bloomFilter.resize(m_bloomLevels);
    for (uint32_t i = 0; i < m_bloomLevels; i++)
    {
        m_bloomFilter[i].assign(m_bloomBins, 0);
    }

    // Initialize global state
    m_T2 = Seconds(0);
    m_flowTable.clear();

    // Initialize RED parameters
    m_cautious = 0;
    m_ptc = m_linkBandwidth.GetBitRate() / (8.0 * m_meanPktSize);

    NS_ASSERT(m_minTh <= m_maxTh);

    m_qAvg = 0.0;
    m_count = 0;
    m_countBytes = 0;
    m_old = 0;
    m_idle = 1;

    double th_diff = (m_maxTh - m_minTh);
    if (th_diff == 0)
    {
        th_diff = 1.0;
    }
    m_vA = 1.0 / th_diff;
    m_curMaxP = 1.0 / m_lInterm;
    m_vB = -m_minTh / th_diff;

    if (m_isGentle)
    {
        m_vC = (1.0 - m_curMaxP) / m_maxTh;
        m_vD = 2.0 * m_curMaxP - 1.0;
    }
    m_idleTime = NanoSeconds(0);

    if (m_qW == 0.0)
    {
        m_qW = 1.0 - std::exp(-1.0 / m_ptc);
    }

    m_vProb = 0.0;

    NS_LOG_DEBUG("\tRRED initialized: L=" << m_bloomLevels << " N=" << m_bloomBins
                                          << " T*=" << m_tStar << "s adaptive=" << m_adaptiveTStar
                                          << "\n\tRED params: minTh=" << m_minTh << " maxTh="
                                          << m_maxTh << " qW=" << m_qW << " ptc=" << m_ptc);
}

} // namespace ns3
