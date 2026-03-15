/*
 * RRED (Robust RED) Queue Disc implementation for NS-3
 *
 * Based on: C. Zhang, J. Yin, Z. Cai, W. Chen,
 * "RRED: Robust RED Algorithm to Counter Low-Rate Denial-of-Service Attacks",
 * IEEE Communications Letters, Vol. 14, No. 5, May 2010.
 *
 * Extension: Adaptive RRED (A-RRED) with Jacobson RTT-based adaptive T*
 */

#ifndef RRED_QUEUE_DISC_H
#define RRED_QUEUE_DISC_H

#include "ns3/boolean.h"
#include "ns3/data-rate.h"
#include "ns3/nstime.h"
#include "ns3/queue-disc.h"
#include "ns3/random-variable-stream.h"

#include <functional>
#include <unordered_map>
#include <vector>

namespace ns3
{

/**
 * @ingroup traffic-control
 * @brief Per-flow state for the RRED detection and filtering mechanism
 */
struct RredFlowInfo
{
    Time T1;              //!< Flow-specific last drop time (by detection/filter block)
    double indicator;     //!< Flow indicator f.I (max of local indicators from Bloom filter bins)
    Time lastArrival;     //!< Last arrival time for this flow (used in A-RRED for RTT estimation)
    double srtt;          //!< Smoothed RTT estimate (A-RRED extension, Jacobson's algorithm)
    double rttvar;        //!< RTT variation estimate (A-RRED extension, Jacobson's algorithm)
    bool srttInitialized; //!< Whether SRTT has been initialized with a first sample
    double adaptiveTStar; //!< Per-flow adaptive T* in seconds (A-RRED)

    RredFlowInfo()
        : T1(Seconds(0)),
          indicator(0.0),
          lastArrival(Seconds(0)),
          srtt(0.0),
          rttvar(0.0),
          srttInitialized(false),
          adaptiveTStar(0.01) // default 10ms
    {
    }
};

/**
 * @ingroup traffic-control
 * @brief Robust RED (RRED) queue disc with optional Adaptive T* (A-RRED)
 *
 * RRED adds a detection and filtering block in front of standard RED.
 * It uses Bloom filters to track per-flow indicators that identify
 * LDoS (Low-rate Denial-of-Service) attack flows. Attack packets are
 * filtered before reaching the RED queue, thereby preserving TCP throughput.
 *
 * The A-RRED extension replaces the fixed T* detection window with
 * a per-flow adaptive value computed using Jacobson's RTT estimation.
 */
class RredQueueDisc : public QueueDisc
{
  public:
    static TypeId GetTypeId();

    RredQueueDisc();
    ~RredQueueDisc() override;

    /**
     * Assign a fixed random variable stream number to the random variables
     * used by this model.
     * @param stream first stream index to use
     * @return the number of stream indices assigned by this model
     */
    int64_t AssignStreams(int64_t stream);

    // Drop reasons
    static constexpr const char* RRED_ATTACK_DROP = "RRED attack filter drop";
    static constexpr const char* UNFORCED_DROP = "Unforced drop";
    static constexpr const char* FORCED_DROP = "Forced drop";

  protected:
    void DoDispose() override;

  private:
    // QueueDisc virtual methods
    bool DoEnqueue(Ptr<QueueDiscItem> item) override;
    Ptr<QueueDiscItem> DoDequeue() override;
    Ptr<const QueueDiscItem> DoPeek() override;
    bool CheckConfig() override;
    void InitializeParams() override;

    // ----- RRED Detection and Filtering -----

    /**
     * @brief Compute a flow hash from the packet's 5-tuple
     * @param item the queue disc item
     * @return the flow index
     */
    uint32_t FlowHash(Ptr<QueueDiscItem> item);

    /**
     * @brief Map a flow hash to Bloom filter bin indices
     * @param flowHash the flow hash
     * @param level the Bloom filter level
     * @return the bin index for this level
     */
    uint32_t GetBloomBin(uint32_t flowHash, uint32_t level);

    /**
     * @brief Update Bloom filter indicators for a flow
     * @param flowHash the flow hash
     * @param increment +1 for normal packets, -1 for suspected attack packets
     */
    void UpdateBloomFilter(uint32_t flowHash, int increment);

    /**
     * @brief Get the flow indicator (max of local indicators from Bloom filter bins)
     * @param flowHash the flow hash
     * @return the indicator value
     */
    double GetFlowIndicator(uint32_t flowHash);

    /**
     * @brief Compute adaptive T* for a flow using Jacobson's RTT estimation
     * @param flowHash the flow hash
     * @param arrivalTime current packet arrival time
     */
    void UpdateAdaptiveTStar(uint32_t flowHash, Time arrivalTime);

    /**
     * @brief Get the detection window T* for a flow
     * @param flowHash the flow hash
     * @return T* as a Time value
     */
    Time GetTStar(uint32_t flowHash);

    // ----- RED Algorithm (internal) -----

    /**
     * @brief Internal RED enqueue — performs average queue estimation and probabilistic dropping
     * @param item the queue disc item
     * @return true if enqueued successfully, false if dropped by RED
     */
    bool RedEnqueue(Ptr<QueueDiscItem> item);

    double Estimator(uint32_t nQueued, uint32_t m, double qAvg, double qW);
    bool DropEarly(Ptr<QueueDiscItem> item, uint32_t qSize);
    double CalculatePNew();
    double ModifyP(double p, uint32_t size);

    // ----- RRED Parameters -----
    uint32_t m_bloomLevels; //!< Number of Bloom filter levels (L)
    uint32_t m_bloomBins;   //!< Number of bins per Bloom filter level (N)
    double m_tStar;         //!< Fixed detection window T* in seconds (default 10ms)

    // Bloom filter storage: m_bloomLevels x m_bloomBins
    std::vector<std::vector<int>> m_bloomFilter;

    // Per-flow state
    std::unordered_map<uint32_t, RredFlowInfo> m_flowTable;

    // Global state
    Time m_T2; //!< Global last drop time (by RED block)

    // ----- A-RRED Extension Parameters -----
    bool m_adaptiveTStar;   //!< True to enable adaptive T* (A-RRED)
    double m_jacobsonAlpha; //!< Alpha for T* = alpha * SRTT + beta * RTTVAR
    double m_jacobsonBeta;  //!< Beta for T* = alpha * SRTT + beta * RTTVAR
    double m_tStarMin;      //!< Minimum T* in seconds
    double m_tStarMax;      //!< Maximum T* in seconds

    // ----- RED Parameters (embedded) -----
    uint32_t m_meanPktSize;   //!< Average packet size
    bool m_isWait;            //!< True for waiting between dropped packets
    bool m_isGentle;          //!< True to increase dropping prob. slowly above maxTh
    double m_minTh;           //!< Minimum threshold for m_qAvg
    double m_maxTh;           //!< Maximum threshold for m_qAvg
    double m_qW;              //!< Queue weight for EWMA
    double m_lInterm;         //!< Max probability of dropping a packet
    DataRate m_linkBandwidth; //!< Link bandwidth
    Time m_linkDelay;         //!< Link delay
    bool m_useEcn;            //!< True if ECN is used
    bool m_useHardDrop;       //!< True to always drop above max threshold

    // ----- RED State Variables -----
    double m_vA;
    double m_vB;
    double m_vC;
    double m_vD;
    double m_curMaxP;
    double m_vProb;
    uint32_t m_countBytes;
    uint32_t m_old;
    uint32_t m_idle;
    double m_ptc;
    double m_qAvg;
    uint32_t m_count;
    uint32_t m_cautious;
    Time m_idleTime;

    Ptr<UniformRandomVariable> m_uv; //!< RNG stream
};

} // namespace ns3

#endif // RRED_QUEUE_DISC_H
